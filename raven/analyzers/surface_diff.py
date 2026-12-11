"""Attack-surface snapshots and diffs: what changed since the last run.

A :class:`Snapshot` is a compact, JSON-safe picture of what one run observed:
hosts (addresses, CNAME targets, ports, technologies), URLs (status, type,
length, title, body hash), endpoint families (``"METHOD family"``), parameter
names per family, JavaScript files, selected security headers per host and
finding fingerprints.  :func:`build_snapshot` assembles one from loosely shaped
rows (the store's ``urls`` / ``assets`` / ``observations`` / ``findings`` rows
fit as they are), :func:`diff_snapshots` compares two of them, and
:func:`rank_changes`, :func:`to_signals` and :func:`render_markdown` turn the
difference into a review queue.

Limits, stated plainly:

* A diff is a **measurement of two captures**, not a statement about the
  target.  A URL can be "removed" because a crawl was shorter, a body hash can
  change because of a CSRF token, and a "new host" is new to the snapshot, not
  necessarily new on the Internet.  Every change carries a stated reason and a
  review score; none of them is a vulnerability verdict.
* A changed CNAME target is flagged for dangling-record review.  This module
  never resolves anything, so it cannot tell whether the new target exists.
* Missing data is not treated as a change: DNS, ports and removed technologies
  are compared only when both snapshots hold data for the host, statuses only
  when both are known, titles only when both are non-empty, and a JavaScript
  file counts as changed only when both hashes are known.  A technology whose
  version was unknown and becomes known is reported neither as new nor as a
  version change.
* Technologies are compared per host.  ``build_snapshot`` folds the
  technologies of a URL row into its host; a hand-written snapshot dict that
  lists technologies only under ``urls`` gets no technology diff.
* Endpoint families use ``raven.analysis.family`` on the URL without its
  query string, so adding a parameter is reported as a new parameter and not
  as a new endpoint.  Parameter *values* are never stored.
* Redaction is heuristic.  In URL keys the values of credential-looking query
  parameters and credential-shaped substrings are replaced by a fixed marker
  (so a rotating session token does not create a new URL on every run); in
  free text (titles, header values, technology names) credential shapes are
  masked with ``raven.analyzers.base.redact``.  Secrets hidden in a URL path
  under an unrecognised shape are kept as they are.
* Sizes are capped (see the ``MAX_*`` constants).  What does not fit is
  dropped and counted in ``Snapshot.truncated`` / ``SurfaceDiff.truncated``;
  counts in ``SurfaceDiff.counts`` stay exact when a list is shortened.
  ``Snapshot.truncated`` counts drop events, so an entry that is offered again
  by a later row is counted again.
* ``Snapshot`` containers are plain dicts and sets.  ``build_snapshot``,
  ``Snapshot.from_dict`` and ``merge_snapshots`` return validated snapshots;
  one constructed by hand is validated (copied) each time it is used, and
  values put into a validated snapshot afterwards are not re-checked.
* Building costs a few tens of microseconds per row (URLs that are not
  already in canonical form cost a full ``canonical_url`` call each); a diff
  of two 50,000-URL snapshots takes a fraction of a second.
* ``render_markdown`` puts identifiers in code spans and backslash-escapes
  free text.  Some renderers still auto-link a bare URL inside escaped text.

Offline and pure: no network, no DNS, no filesystem, no subprocesses.
"""
from __future__ import annotations

import hashlib
import heapq
import ipaddress
import json
import re
from dataclasses import dataclass, field
from itertools import islice
from typing import Any, Callable, Iterable, Optional
from urllib.parse import unquote_plus

from raven.analysis import family as _url_family
from raven.analyzers.base import Signal, clip, redact
from raven.scope import canonical_url, hostname

__all__ = [
    "ANALYZER",
    "MAX_HOSTS",
    "MAX_ROWS",
    "MAX_URLS",
    "SECURITY_HEADERS",
    "Change",
    "DiffOptions",
    "Snapshot",
    "SurfaceDiff",
    "build_snapshot",
    "diff_snapshots",
    "merge_snapshots",
    "rank_changes",
    "render_markdown",
    "snapshot_stats",
    "to_signals",
]

ANALYZER = "surface_diff"
SNAPSHOT_VERSION = 1

# Size caps.  Rows and entries beyond a cap are dropped and counted.
MAX_ROWS = 1_000_000
MAX_HOSTS = 50_000
MAX_URLS = 200_000
MAX_ENDPOINTS = 200_000
MAX_PARAM_FAMILIES = 100_000
MAX_PARAMS_PER_FAMILY = 200
MAX_JS_FILES = 100_000
MAX_FINDINGS = 100_000
MAX_IPS_PER_HOST = 64
MAX_CNAMES_PER_HOST = 16
MAX_PORTS_PER_HOST = 1024
MAX_TECH_PER_ITEM = 64
MAX_HEADERS_SCANNED = 500
MAX_TITLE_CHARS = 200
MAX_TECH_CHARS = 80
_TECH_NAME_CHARS = 48
MAX_HEADER_VALUE_CHARS = 512
MAX_LABEL_CHARS = 120
MAX_PARAM_CHARS = 100
MAX_FAMILY_CHARS = 2048
MAX_JSON_FIELD_CHARS = 262_144
_MAX_AUTHORITY_CACHE = 4096

# Response headers kept per host (lower-case names).
SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "content-security-policy-report-only",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-embedder-policy",
    "cross-origin-resource-policy",
    "access-control-allow-origin",
    "access-control-allow-credentials",
)
_SECURITY_HEADER_SET = frozenset(SECURITY_HEADERS)
# Dropping one of these relaxes nothing, so it is reported as "removed".
_RELAXING_HEADERS = frozenset({
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "content-security-policy-report-only",
})
_KEPT_HEADERS = _SECURITY_HEADER_SET | {"content-type", "server", "x-powered-by"}

_STATE_CHANGING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_URL_MARK = "REDACTED"

# Credential shapes.  Prefixes are assembled from pieces so that no
# credential-looking literal exists in this file.
_CRED_PREFIXES = (
    "sk_" "live_", "sk_" "test_", "rk_" "live_", "pk_" "live_",
    "AK" "IA", "AS" "IA",
    "gh" "p_", "gh" "o_", "gh" "s_", "gh" "u_", "gh" "r_", "github_" "pat_",
    "xox" "b-", "xox" "p-", "xox" "a-", "xox" "r-", "xox" "s-",
    "AI" "za", "gl" "pat-",
)
# The look-behind lets a JWT start only at a token boundary, which keeps the
# scan linear on input made of repeated "eyJ".
_CRED_RE = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,1000}\.[A-Za-z0-9_-]{4,2000}(?:\.[A-Za-z0-9_-]{0,1000})?"
    r"|(?:" + "|".join(re.escape(p) for p in _CRED_PREFIXES) + r")[A-Za-z0-9_-]{8,200}"
)
_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)(\s{1,3})([A-Za-z0-9._~+/=-]{8,400})")
# name = value / name: value.  The look-aheads skip values this module has
# already masked, which keeps scrubbing idempotent across save and load.
_ASSIGN_RE = re.compile(
    r"(?i)(pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key"
    r"|auth(?:orization)?|session(?:id)?|jwt|signature)"
    r"([\"']?\s{0,3}[=:]\s{0,3}[\"']?)"
    r"(?!\*{1,8}(?:[\s&;,\"'<>]|$))(?![^\s]{0,4}\u2026\[redacted\s)"
    r"([^\s&;,\"'<>]{4,400})"
)
_SENSITIVE_PARAM_RE = re.compile(
    r"pass|pwd|secret|token|api[_-]?key|auth|session|sig|jwt|bearer|credential|otp"
    r"|key$|^code$|^sid$"
)

# Already-canonical URLs in a narrow shape.  When the scheme and authority of
# such a URL have been confirmed by ``canonical_url`` once, the URL is its own
# canonical form and the (much slower) full call is skipped.
_CANON_RE = re.compile(
    r"(https?://[a-z0-9.-]{1,253}(?::[0-9]{1,5})?)"
    r"/[A-Za-z0-9/._~%!$&'()*+,;=:@-]*"
    r"(?:\?[A-Za-z0-9/._~%!$&'()*+,;=:@?\[\]-]+)?"
)
_FAMILY_RE = re.compile(r"https?://[^\s/?#\\]{1,260}(?:/[^\s?#\\]*)?")
_METHOD_RE = re.compile(r"[A-Z][A-Z0-9_-]{0,15}")
_HASH_RE = re.compile(r"[A-Za-z0-9+/=:_-]{1,128}")
_FINGERPRINT_RE = re.compile(r"[A-Za-z0-9._:@+=/-]{1,128}")
_CONTENT_TYPE_RE = re.compile(r"[a-z0-9!#$&^_.+-]{1,60}/[a-z0-9!#$&^_.+-]{1,60}")
_TAKEN_AT_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:[T ][0-9:.+Zz-]{0,32})?")
_VERSION_RE = re.compile(r"v?([0-9][0-9a-z.+_-]{0,23})")
_TECH_RE = re.compile(
    r"([a-z0-9][a-z0-9 .+#_-]{0,46}?)[ :@]v?([0-9][0-9a-z.+_-]{0,23})(?:\s.{0,80})?"
)
_NONCE_RE = re.compile(r"'nonce-[A-Za-z0-9+/=_-]{1,200}'")
_MAX_AGE_RE = re.compile(r"max-age\s{0,3}=\s{0,3}\"?([0-9]{1,12})")
_ADMIN_RE = re.compile(
    r"(?:^|[./_-])(admin|administrator|console|manage|management|dashboard|backoffice"
    r"|internal|debug|actuator|staff|superuser|sysadmin|phpmyadmin|wp-admin)(?:[./_-]|$)"
)
_MD_ESCAPE_RE = re.compile(r"([\\`*_{}\[\]()#+\-!|~$:@=])")

_KINDS = frozenset({"host", "url", "endpoint", "param", "js", "finding"})
_HOST_KEYS = ("host", "hostname", "domain")
_FINDING_HINTS = ("fingerprint", "severity", "cwe_id", "verification_status")
_EXACT_STATUS = frozenset({200, 201, 204, 301, 302, 303, 307, 308, 400, 401, 403, 404, 405, 429})
_REFERRER_RANK = {
    "no-referrer": 0, "same-origin": 1, "strict-origin": 2,
    "strict-origin-when-cross-origin": 3, "origin": 4, "origin-when-cross-origin": 5,
    "no-referrer-when-downgrade": 6, "unsafe-url": 7,
}
_CSP_WEAK_TOKENS = ("'unsafe-inline'", "'unsafe-eval'", "'unsafe-hashes'", "*", "data:", "http:")
_CSP_KEY_DIRECTIVES = ("default-src", "script-src", "object-src", "base-uri",
                       "frame-ancestors", "form-action")


# ---------------------------------------------------------------------------
# Value normalisation (every input is hostile)
# ---------------------------------------------------------------------------

def _mask(token: str) -> str:
    """``redact`` that never returns something longer than the secret itself."""
    masked = redact(token)
    return masked if len(masked) <= len(token) else "*" * 8


def _scrub(text: str) -> str:
    """Mask credential-shaped pieces of a short, already bounded text."""
    if not text:
        return text
    if _CRED_RE.search(text):
        text = _CRED_RE.sub(lambda m: _mask(m.group(0)), text)
    if _BEARER_RE.search(text):
        text = _BEARER_RE.sub(lambda m: m.group(1) + m.group(2) + _mask(m.group(3)), text)
    if _ASSIGN_RE.search(text):
        text = _ASSIGN_RE.sub(lambda m: m.group(1) + m.group(2) + _mask(m.group(3)), text)
    return text


def _text(value: Any, limit: int) -> str:
    """Printable, single-line text of at most ``limit`` characters ("" if unusable)."""
    if value is None or isinstance(value, bool):
        return ""
    if isinstance(value, str):
        text = value[: limit * 4]
    elif isinstance(value, (bytes, bytearray)):
        text = bytes(value[: limit * 4]).decode("utf-8", "replace")
    elif isinstance(value, int):
        if value.bit_length() > 128:
            return ""
        text = str(value)
    elif isinstance(value, float):
        text = repr(value)
    else:
        return ""
    if len(text) <= limit and text.isprintable() and "  " not in text and text == text.strip():
        return text
    text = "".join(c if c.isprintable() else " " for c in text)
    return " ".join(text.split())[:limit].rstrip()


def _free_text(value: Any, limit: int) -> str:
    return _scrub(_text(value, limit))


def _int(value: Any, low: int, high: int) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        number = value
    elif isinstance(value, float):
        if not value.is_integer():
            return None
        number = int(value)
    elif isinstance(value, str):
        text = value.strip() if len(value) <= 24 else ""
        if not (text.isascii() and text.isdigit()):
            return None
        number = int(text)
    else:
        return None
    return number if low <= number <= high else None


def _status(value: Any) -> Optional[int]:
    return _int(value, 100, 599)


def _length(value: Any) -> Optional[int]:
    return _int(value, 0, 2 ** 53)


def _content_type(value: Any) -> str:
    text = _text(value, 200).partition(";")[0].strip().lower()
    return text if _CONTENT_TYPE_RE.fullmatch(text) else ""


def _hash(value: Any) -> str:
    text = value.strip() if isinstance(value, str) and len(value) <= 160 else ""
    return text if _HASH_RE.fullmatch(text) else ""


def _host(value: Any) -> str:
    if not isinstance(value, str) or not value or len(value) > 300:
        return ""
    try:
        return hostname(value)
    except (ValueError, UnicodeError):
        return ""


def _ip(value: Any) -> str:
    if not isinstance(value, str) or len(value) > 64:
        return ""
    try:
        return ipaddress.ip_address(value.strip().strip("[]")).compressed
    except ValueError:
        return ""


def _method(value: Any) -> str:
    if value is None or value == "":
        return "GET"
    text = value.strip().upper() if isinstance(value, str) and len(value) <= 32 else ""
    return text if _METHOD_RE.fullmatch(text) else ""


def _param_name(value: Any) -> str:
    text = _text(value, MAX_PARAM_CHARS)
    if not text or " " in text:
        return ""
    return _mask(text) if _CRED_RE.search(text) else text


def _fingerprint(value: Any) -> str:
    text = _text(value, 400)
    if not text:
        return ""
    if _FINGERPRINT_RE.fullmatch(text) and not _CRED_RE.search(text):
        return text
    return "h:" + hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:32]


def _label(value: Any) -> str:
    return _free_text(value, MAX_LABEL_CHARS)


def _taken_at(value: Any) -> str:
    text = _text(value, 48)
    return text if _TAKEN_AT_RE.fullmatch(text) else ""


def _tech(value: Any) -> str:
    """Canonical ``name`` or ``name/version`` (lower case), "" if unusable."""
    if isinstance(value, dict):
        name = " ".join(_free_text(value.get("name"), 60).lower().replace("/", " ").split())
        name = name[:_TECH_NAME_CHARS].strip()
        if not name:
            return ""
        match = _VERSION_RE.fullmatch(_text(value.get("version"), 40).lower())
        return f"{name}/{match.group(1)}" if match else _tech(name)
    if not isinstance(value, str):
        return ""
    text = _free_text(value, MAX_TECH_CHARS).lower()
    if not text:
        return ""
    if "/" in text:
        name, _, rest = text.partition("/")
        name = name.strip()[:_TECH_NAME_CHARS].strip()
        match = _VERSION_RE.fullmatch(rest.split(" ", 1)[0])
        if name and match:
            return f"{name}/{match.group(1)}"
        text = " ".join(text.replace("/", " ").split())
    # Try the whole text, then its bounded prefix, so that parsing the result
    # again gives the same result.
    for candidate in (text, text[:_TECH_NAME_CHARS].strip()):
        match = _TECH_RE.fullmatch(candidate)
        if match:
            return f"{match.group(1).strip()}/{match.group(2)}"
    return text[:_TECH_NAME_CHARS].strip()


def _tech_parts(entry: str) -> tuple:
    name, _, version = entry.partition("/")
    return name, version


def _bounded(value: Any, cap: int) -> list:
    """At most ``cap`` items of a scalar or collection, chosen deterministically."""
    if value is None:
        return []
    if isinstance(value, (str, bytes, bytearray, int, float)):
        return [value]
    if isinstance(value, dict):
        return [value] if cap > 0 else []
    if isinstance(value, (set, frozenset)):
        # Set order depends on the hash seed; keep the smallest strings instead.
        strings = (v for v in value if isinstance(v, str))
        if len(value) <= cap:
            return sorted(strings)
        return heapq.nsmallest(cap, strings)
    if isinstance(value, (list, tuple)):
        return list(value[:cap])
    return []


def _json_field(value: Any) -> Any:
    """Parse a JSON object/array stored as text (as the store does); else ``None``."""
    if not isinstance(value, str) or not 2 <= len(value) <= MAX_JSON_FIELD_CHARS:
        return None
    if value[0] not in "{[":
        return None
    try:
        return json.loads(value)
    except (ValueError, RecursionError):
        return None


def _nested(row: dict) -> dict:
    """Secondary field source: the store's ``evidence`` / ``probe`` / ``data`` blob."""
    for key in ("evidence", "probe", "data"):
        value = row.get(key)
        if isinstance(value, str):
            value = _json_field(value)
        if isinstance(value, dict) and value:
            return value
    return {}


def _pick(row: dict, extra: dict, *names: str) -> Any:
    for name in names:
        value = row.get(name)
        if value is not None and value != "":
            return value
    if extra:
        for name in names:
            value = extra.get(name)
            if value is not None and value != "":
                return value
    return None


def _header_map(value: Any) -> Optional[dict]:
    """Kept headers as ``{lower-case name: value}``; ``None`` when no headers were supplied."""
    if isinstance(value, str):
        value = _json_field(value)
    if isinstance(value, dict):
        pairs: Iterable = islice(value.items(), MAX_HEADERS_SCANNED)
    elif isinstance(value, (list, tuple)):
        pairs = (p for p in value[:MAX_HEADERS_SCANNED]
                 if isinstance(p, (list, tuple)) and len(p) == 2)
    else:
        return None
    result: dict = {}
    for name, raw in pairs:
        if not isinstance(name, str) or len(name) > 64:
            continue
        name = name.strip().lower()
        if name not in _KEPT_HEADERS:
            continue
        if isinstance(raw, (list, tuple)):
            raw = ", ".join(v for v in raw[:8] if isinstance(v, str))
        text = _text(raw, MAX_HEADER_VALUE_CHARS)
        if not text:
            continue
        if name.startswith("content-security-policy"):
            text = _NONCE_RE.sub("'nonce-*'", text)   # per-response nonces are not a change
        text = _scrub(text)
        result[name] = f"{result[name]}, {text}"[:MAX_HEADER_VALUE_CHARS] if name in result else text
    return result


def _security_headers(headers: dict) -> dict:
    return {name: headers[name] for name in sorted(headers) if name in _SECURITY_HEADER_SET}


def _redact_query(url: str) -> str:
    base, _, query = url.partition("?")
    parts = query.split("&")
    changed = False
    for index, part in enumerate(parts):
        name, _, value = part.partition("=")
        if not value or value == _URL_MARK:
            continue
        if _SENSITIVE_PARAM_RE.search(unquote_plus(name[:200]).lower()):
            parts[index] = f"{name}={_URL_MARK}"
            changed = True
    return f"{base}?{'&'.join(parts)}" if changed else url


def _query_names(url: str) -> list:
    query = url.partition("?")[2]
    if not query:
        return []
    names = []
    for part in query.split("&"):
        if part:
            names.append(unquote_plus(part.partition("=")[0][:400]))
    return names


def _authority(url: str) -> tuple:
    """(scheme, host, port) of a canonical URL."""
    scheme, _, rest = url.partition("://")
    authority = rest.partition("/")[0]
    if authority.startswith("["):
        host, _, tail = authority[1:].partition("]")
        port = tail[1:]
    else:
        host, _, port = authority.partition(":")
    number = int(port) if port.isdigit() else (443 if scheme == "https" else 80)
    return scheme, host, number


def _family_of(url: str) -> str:
    return _url_family(url.partition("?")[0])[:MAX_FAMILY_CHARS]


def _scrub_tail(url: str) -> str:
    """Replace credential shapes after the authority (the host is never rewritten)."""
    cut = url.find("/", url.find("://") + 3)
    if cut < 0 or not _CRED_RE.search(url, cut):
        return url
    return url[:cut] + _CRED_RE.sub(_URL_MARK, url[cut:])


def _split_family(value: Any) -> tuple:
    """(base family, parameter names) from a family string; ("", []) if invalid.

    The store's families carry their sorted query keys (``...?a&b``); the keys
    become parameter names and the base is what endpoints are keyed on.
    """
    if not isinstance(value, str) or not value or len(value) > MAX_FAMILY_CHARS:
        return "", []
    if not value.isprintable():
        return "", []
    base, _, query = value.partition("?")
    if not _FAMILY_RE.fullmatch(base):
        return "", []
    base = _scrub_tail(base)
    names = [n for n in query.split("&")[:MAX_PARAMS_PER_FAMILY * 2] if n] if query else []
    return base, names


def _extend(target: list, values: Iterable, cap: int) -> int:
    """Append unseen values up to ``cap``; return how many did not fit."""
    dropped = 0
    for value in values:
        if value in target:
            continue
        if len(target) >= cap:
            dropped += 1
        else:
            target.append(value)
    return dropped


def _blank_host() -> dict:
    return {"ips": [], "cnames": [], "ports": [], "tech": [], "status": None, "title": ""}


def _host_record(row: dict, extra: dict) -> dict:
    record = _blank_host()
    for raw in _bounded(_pick(row, extra, "ips", "ip", "addresses", "a"), MAX_IPS_PER_HOST * 2):
        address = _ip(raw)
        if address and address not in record["ips"] and len(record["ips"]) < MAX_IPS_PER_HOST:
            record["ips"].append(address)
    for raw in _bounded(_pick(row, extra, "cnames", "cname"), MAX_CNAMES_PER_HOST * 2):
        target = _host(raw)
        if target and target not in record["cnames"] and len(record["cnames"]) < MAX_CNAMES_PER_HOST:
            record["cnames"].append(target)
    for raw in _bounded(_pick(row, extra, "ports", "port"), MAX_PORTS_PER_HOST * 2):
        if isinstance(raw, dict):
            raw = raw.get("port")
        port = _int(raw, 1, 65535)
        if port and port not in record["ports"] and len(record["ports"]) < MAX_PORTS_PER_HOST:
            record["ports"].append(port)
    record["tech"] = _tech_list(row, extra)
    record["status"] = _status(_pick(row, extra, "status", "status_code"))
    record["title"] = _free_text(_pick(row, extra, "title"), MAX_TITLE_CHARS)
    return record


def _tech_list(row: dict, extra: dict, headers: Optional[dict] = None) -> list:
    result: list = []
    for raw in _bounded(_pick(row, extra, "tech", "technologies"), MAX_TECH_PER_ITEM * 2):
        entry = _tech(raw)
        if entry and entry not in result and len(result) < MAX_TECH_PER_ITEM:
            result.append(entry)
    # A Server / X-Powered-By banner is technology evidence too.
    banners = [_pick(row, extra, "server")]
    if headers:
        banners += [headers.get("server"), headers.get("x-powered-by")]
    for raw in banners:
        entry = _tech(raw) if isinstance(raw, str) else ""
        if entry and entry not in result and len(result) < MAX_TECH_PER_ITEM:
            result.append(entry)
    return result


def _url_record(row: dict, extra: dict, headers: Optional[dict]) -> dict:
    content_type = _content_type(_pick(row, extra, "content_type", "mime"))
    if not content_type and headers:
        content_type = _content_type(headers.get("content-type"))
    return {
        "status": _status(_pick(row, extra, "status", "status_code", "response_status")),
        "content_type": content_type,
        "content_length": _length(_pick(row, extra, "content_length", "length",
                                        "response_body_len")),
        "title": _free_text(_pick(row, extra, "title"), MAX_TITLE_CHARS),
        "body_hash": _hash(_pick(row, extra, "body_hash", "response_body_hash", "hash")),
        "tech": _tech_list(row, extra, headers),
    }


# ---------------------------------------------------------------------------
# Snapshot
# ---------------------------------------------------------------------------

@dataclass
class Snapshot:
    """What one run observed.  See the module docstring for the field shapes."""

    label: str = ""
    taken_at: str = ""                              # ISO string supplied by the caller
    hosts: dict = field(default_factory=dict)       # host -> {ips, cnames, ports, tech, status, title}
    urls: dict = field(default_factory=dict)        # canonical URL -> {status, content_type, ...}
    endpoints: set = field(default_factory=set)     # "METHOD family"
    params: dict = field(default_factory=dict)      # family -> {names}
    js_files: dict = field(default_factory=dict)    # URL -> body hash ("" when unknown)
    headers: dict = field(default_factory=dict)     # host -> {security header: value}
    findings: set = field(default_factory=set)      # fingerprints
    skipped: int = 0                                # invalid rows/entries that were ignored
    truncated: dict = field(default_factory=dict)   # cap name -> entries dropped
    _validated: bool = field(default=False, init=False, repr=False, compare=False)

    @classmethod
    def from_dict(cls, data: Any) -> "Snapshot":
        """Rebuild a snapshot from :meth:`to_dict` output (or any similar mapping).

        Every value is re-validated; invalid entries are skipped and counted.
        Raises ``ValueError`` when ``data`` is not a mapping.
        """
        if not isinstance(data, dict):
            raise ValueError("snapshot must be a mapping")
        builder = _Builder()
        builder.load(data)
        return builder.finish(label=data.get("label"), taken_at=data.get("taken_at"))

    def to_dict(self) -> dict:
        """Stable, sorted, JSON-safe representation."""
        snap = _ensure(self)
        return {
            "version": SNAPSHOT_VERSION,
            "label": snap.label,
            "taken_at": snap.taken_at,
            "hosts": {
                host: {
                    "ips": list(rec["ips"]), "cnames": list(rec["cnames"]),
                    "ports": list(rec["ports"]), "tech": list(rec["tech"]),
                    "status": rec["status"], "title": rec["title"],
                }
                for host, rec in sorted(snap.hosts.items())
            },
            "urls": {
                url: {
                    "status": rec["status"], "content_type": rec["content_type"],
                    "content_length": rec["content_length"], "title": rec["title"],
                    "body_hash": rec["body_hash"], "tech": list(rec["tech"]),
                }
                for url, rec in sorted(snap.urls.items())
            },
            "endpoints": sorted(snap.endpoints),
            "params": {fam: sorted(names) for fam, names in sorted(snap.params.items())},
            "js_files": dict(sorted(snap.js_files.items())),
            "headers": {host: dict(sorted(values.items()))
                        for host, values in sorted(snap.headers.items())},
            "findings": sorted(snap.findings),
            "skipped": snap.skipped,
            "truncated": dict(sorted(snap.truncated.items())),
        }


class _Builder:
    """Accumulates validated snapshot parts under the size caps."""

    def __init__(self) -> None:
        self.hosts: dict = {}
        self.urls: dict = {}
        self.endpoints: set = set()
        self.params: dict = {}
        self.js_files: dict = {}
        self.headers: dict = {}
        self.findings: set = set()
        self.skipped = 0
        self.truncated: dict = {}
        self._header_source: dict = {}   # host -> preference key of the row its headers came from
        self._authorities: set = set()   # scheme://authority strings confirmed canonical
        self._handlers = {
            "url": self._row_url, "js": self._row_js, "host": self._row_host,
            "endpoint": self._row_endpoint, "param": self._row_endpoint,
            "finding": self._row_finding,
        }

    # -- bookkeeping -------------------------------------------------------

    def _drop(self, what: str, count: int = 1) -> None:
        if count > 0:
            self.truncated[what] = self.truncated.get(what, 0) + count

    def canonical(self, value: Any) -> str:
        """Canonical, credential-free URL key; "" when the value is not a usable URL."""
        if isinstance(value, (bytes, bytearray)):
            value = bytes(value[:8200]).decode("utf-8", "replace")
        if not isinstance(value, str) or not value or len(value) > 8192:
            return ""
        match = _CANON_RE.fullmatch(value)
        if match is not None and match.group(1) in self._authorities:
            url = value
        else:
            try:
                url = canonical_url(value)
            except (ValueError, UnicodeError, TypeError):
                return ""
            if match is not None and len(self._authorities) < _MAX_AUTHORITY_CACHE:
                origin = match.group(1) + "/"
                try:
                    if canonical_url(origin) == origin:
                        self._authorities.add(match.group(1))
                except (ValueError, UnicodeError, TypeError):
                    pass
        if "?" in url:
            url = _redact_query(url)
        return _scrub_tail(url)

    # -- parts -------------------------------------------------------------

    def host(self, name: str) -> Optional[dict]:
        record = self.hosts.get(name)
        if record is None:
            if len(self.hosts) >= MAX_HOSTS:
                self._drop("hosts")
                return None
            record = self.hosts[name] = _blank_host()
        return record

    def merge_host(self, name: str, new: dict) -> None:
        record = self.host(name)
        if record is None:
            return
        self._drop("ips", _extend(record["ips"], new["ips"], MAX_IPS_PER_HOST))
        self._drop("cnames", _extend(record["cnames"], new["cnames"], MAX_CNAMES_PER_HOST))
        self._drop("ports", _extend(record["ports"], new["ports"], MAX_PORTS_PER_HOST))
        self._drop("tech", _extend(record["tech"], new["tech"], MAX_TECH_PER_ITEM))
        if new["status"] is not None:
            record["status"] = new["status"]
        if new["title"]:
            record["title"] = new["title"]

    def merge_url(self, url: str, new: dict) -> bool:
        record = self.urls.get(url)
        if record is None:
            if len(self.urls) >= MAX_URLS:
                self._drop("urls")
                return False
            self.urls[url] = new
            return True
        for key in ("status", "content_length"):
            if new[key] is not None:
                record[key] = new[key]
        for key in ("content_type", "title", "body_hash"):
            if new[key]:
                record[key] = new[key]
        self._drop("tech", _extend(record["tech"], new["tech"], MAX_TECH_PER_ITEM))
        return True

    def add_endpoint(self, method: str, family: str) -> None:
        endpoint = f"{method} {family}"
        if endpoint in self.endpoints:
            return
        if len(self.endpoints) >= MAX_ENDPOINTS:
            self._drop("endpoints")
            return
        self.endpoints.add(endpoint)

    def add_params(self, family: str, names: Iterable) -> None:
        current = self.params.get(family)
        for raw in names:
            name = _param_name(raw)
            if not name:
                continue
            if current is None:
                if len(self.params) >= MAX_PARAM_FAMILIES:
                    self._drop("param_families")
                    return
                current = self.params[family] = set()
            if name in current:
                continue
            if len(current) >= MAX_PARAMS_PER_FAMILY:
                self._drop("params")
                continue
            current.add(name)

    def add_js(self, url: str, digest: str) -> None:
        if url in self.js_files:
            if digest:
                self.js_files[url] = digest
            return
        if len(self.js_files) >= MAX_JS_FILES:
            self._drop("js_files")
            return
        self.js_files[url] = digest

    def offer_headers(self, host: str, headers: dict, preference: tuple) -> None:
        """Keep the headers of the most preferred URL row seen for ``host``.

        Crawl order differs between runs, so "first seen" would make the header
        set flap; HTTPS and the lexically smallest URL (the root) are preferred.
        """
        if host not in self.hosts:
            return
        current = self._header_source.get(host)
        if current is not None and current <= preference:
            return
        self._header_source[host] = preference
        self.headers[host] = _security_headers(headers)

    def set_headers(self, host: str, headers: dict) -> None:
        """Headers stated for the host itself replace anything taken from URL rows."""
        if host in self.hosts:
            self._header_source[host] = ()
            self.headers[host] = _security_headers(headers)

    def add_finding(self, fingerprint: str) -> None:
        if fingerprint in self.findings:
            return
        if len(self.findings) >= MAX_FINDINGS:
            self._drop("findings")
            return
        self.findings.add(fingerprint)

    # -- loosely shaped rows ----------------------------------------------

    def add_row(self, row: Any) -> None:
        if not isinstance(row, dict):
            self.skipped += 1
            return
        kind = row.get("kind")
        if not isinstance(kind, str) or kind.lower() not in _KINDS:
            kind = row.get("type")
        kind = kind.lower() if isinstance(kind, str) and kind.lower() in _KINDS else ""
        if not kind:
            if any(key in row for key in _FINDING_HINTS):
                kind = "finding"
            elif "url" in row:
                kind = "url"
            elif any(key in row for key in _HOST_KEYS):
                kind = "host"
            elif "family" in row:
                kind = "endpoint"
        handler = self._handlers.get(kind)
        if handler is None or not handler(row, kind):
            self.skipped += 1

    def _row_url(self, row: dict, kind: str) -> bool:
        url = self.canonical(row.get("url"))
        if not url:
            return False
        method = _method(row.get("method"))
        extra = _nested(row)
        headers = _header_map(_pick(row, extra, "headers", "response_headers"))
        record = _url_record(row, extra, headers)
        scheme, host, port = _authority(url)
        host_record = self.host(host)
        if host_record is not None:
            self._drop("ports", _extend(host_record["ports"], (port,), MAX_PORTS_PER_HOST))
            if record["tech"]:
                self._drop("tech", _extend(host_record["tech"], record["tech"], MAX_TECH_PER_ITEM))
            if headers is not None:
                self.offer_headers(host, headers, (scheme != "https", url))
        if not self.merge_url(url, record):
            return True
        family = _family_of(url)
        if method:
            self.add_endpoint(method, family)
        names = _query_names(url)
        declared = _pick(row, extra, "params", "parameters")
        if declared is not None:
            names += list(islice(declared, MAX_PARAMS_PER_FAMILY)) \
                if isinstance(declared, dict) else _bounded(declared, MAX_PARAMS_PER_FAMILY)
        if names:
            self.add_params(family, names)
        path = url.partition("?")[0]
        if path.endswith((".js", ".mjs")) or "javascript" in record["content_type"]:
            self.add_js(url, record["body_hash"])
        for raw in _bounded(_pick(row, extra, "scripts"), 200):
            script = self.canonical(raw)
            if script:
                self.add_js(script, "")
        return True

    def _row_js(self, row: dict, kind: str) -> bool:
        url = self.canonical(row.get("url"))
        if not url:
            return False
        extra = _nested(row)
        _, host, port = _authority(url)
        host_record = self.host(host)
        if host_record is not None:
            self._drop("ports", _extend(host_record["ports"], (port,), MAX_PORTS_PER_HOST))
        self.add_js(url, _hash(_pick(row, extra, "hash", "body_hash", "response_body_hash")))
        return True

    def _row_host(self, row: dict, kind: str) -> bool:
        name = ""
        for key in _HOST_KEYS:
            name = _host(row.get(key))
            if name:
                break
        if not name:
            return False
        extra = _nested(row)
        self.merge_host(name, _host_record(row, extra))
        headers = _header_map(_pick(row, extra, "headers", "response_headers"))
        if headers is not None:
            self.set_headers(name, headers)
        return True

    def _row_endpoint(self, row: dict, kind: str) -> bool:
        family, names = _split_family(row.get("family"))
        if not family:
            url = self.canonical(row.get("url"))
            if not url:
                return False
            family, names = _family_of(url), _query_names(url)
        method = _method(row.get("method"))
        if kind != "param":
            if not method:
                return False
            self.add_endpoint(method, family)
        declared = _pick(row, {}, "params", "parameters")
        if declared is None and kind == "param":
            declared = row.get("name")
        if declared is not None:
            names = names + (list(islice(declared, MAX_PARAMS_PER_FAMILY))
                             if isinstance(declared, dict)
                             else _bounded(declared, MAX_PARAMS_PER_FAMILY))
        if names:
            self.add_params(family, names)
        return True

    def _row_finding(self, row: dict, kind: str) -> bool:
        fingerprint = _fingerprint(_pick(row, {}, "fingerprint", "fp"))
        if not fingerprint:
            title = _text(row.get("title"), 300)
            url = self.canonical(row.get("url"))
            if not title and not url:
                return False
            weakness = _text(_pick(row, {}, "cwe_id", "cwe"), 40)
            material = "\x1f".join((title, url, weakness)).encode("utf-8", "replace")
            fingerprint = "h:" + hashlib.sha256(material).hexdigest()[:32]
        self.add_finding(fingerprint)
        return True

    # -- snapshot-shaped mappings -----------------------------------------

    def load(self, data: dict) -> None:
        """Merge a snapshot-shaped mapping, re-validating every value."""
        hosts = data.get("hosts")
        if isinstance(hosts, dict):
            self._drop("hosts", max(len(hosts) - MAX_HOSTS * 2, 0))
            for name, raw in islice(hosts.items(), MAX_HOSTS * 2):
                host = _host(name)
                if not host:
                    self.skipped += 1
                    continue
                self.merge_host(host, _host_record(raw if isinstance(raw, dict) else {}, {}))
        urls = data.get("urls")
        if isinstance(urls, dict):
            self._drop("urls", max(len(urls) - MAX_URLS * 2, 0))
            for raw_url, raw in islice(urls.items(), MAX_URLS * 2):
                url = self.canonical(raw_url)
                if not url:
                    self.skipped += 1
                    continue
                self.merge_url(url, _url_record(raw if isinstance(raw, dict) else {}, {}, None))
        endpoints = data.get("endpoints")
        for raw in _bounded(endpoints, MAX_ENDPOINTS * 2):
            method, _, rest = raw.partition(" ") if isinstance(raw, str) else ("", "", "")
            family = _split_family(rest)[0]
            if not family or not method or _method(method) != method:
                self.skipped += 1
                continue
            self.add_endpoint(method, family)
        params = data.get("params")
        if isinstance(params, dict):
            self._drop("param_families", max(len(params) - MAX_PARAM_FAMILIES * 2, 0))
            for raw_family, names in islice(params.items(), MAX_PARAM_FAMILIES * 2):
                family = _split_family(raw_family)[0]
                if not family:
                    self.skipped += 1
                    continue
                self.add_params(family, _bounded(names, MAX_PARAMS_PER_FAMILY * 2))
        js_files = data.get("js_files")
        if isinstance(js_files, dict):
            self._drop("js_files", max(len(js_files) - MAX_JS_FILES * 2, 0))
            for raw_url, digest in islice(js_files.items(), MAX_JS_FILES * 2):
                url = self.canonical(raw_url)
                if not url:
                    self.skipped += 1
                    continue
                self.add_js(url, _hash(digest))
        headers = data.get("headers")
        if isinstance(headers, dict):
            for name, values in islice(headers.items(), MAX_HOSTS * 2):
                host = _host(name)
                kept = _header_map(values)
                if not host or kept is None:
                    self.skipped += 1
                    continue
                if host not in self.hosts and self.host(host) is None:
                    continue
                self.set_headers(host, kept)
        for raw in _bounded(data.get("findings"), MAX_FINDINGS * 2):
            fingerprint = _fingerprint(raw)
            if not fingerprint:
                self.skipped += 1
                continue
            self.add_finding(fingerprint)
        self.skipped += _int(data.get("skipped"), 0, 2 ** 53) or 0
        truncated = data.get("truncated")
        if isinstance(truncated, dict):
            for key, count in islice(truncated.items(), 32):
                name = _text(key, 32)
                if name and name.replace("_", "").isalnum():
                    self._drop(name, _int(count, 0, 2 ** 53) or 0)

    def finish(self, *, label: Any = "", taken_at: Any = "") -> Snapshot:
        for record in self.hosts.values():
            record["ips"].sort()
            record["cnames"].sort()
            record["ports"].sort()
            record["tech"].sort()
        for record in self.urls.values():
            if len(record["tech"]) > 1:
                record["tech"].sort()
        snapshot = Snapshot(
            label=_label(label), taken_at=_taken_at(taken_at),
            hosts=self.hosts, urls=self.urls, endpoints=self.endpoints, params=self.params,
            js_files=self.js_files, headers=self.headers, findings=self.findings,
            skipped=self.skipped, truncated=dict(sorted(self.truncated.items())),
        )
        snapshot._validated = True
        return snapshot


def _ensure(snapshot: Any) -> Snapshot:
    """A validated snapshot from a ``Snapshot`` or a snapshot dict."""
    if isinstance(snapshot, Snapshot):
        if snapshot._validated:
            return snapshot
        builder = _Builder()
        builder.load({
            "hosts": snapshot.hosts, "urls": snapshot.urls, "endpoints": snapshot.endpoints,
            "params": snapshot.params, "js_files": snapshot.js_files,
            "headers": snapshot.headers, "findings": snapshot.findings,
            "skipped": snapshot.skipped, "truncated": snapshot.truncated,
        })
        return builder.finish(label=snapshot.label, taken_at=snapshot.taken_at)
    if isinstance(snapshot, dict):
        return Snapshot.from_dict(snapshot)
    raise TypeError("expected a Snapshot or a snapshot mapping")


def build_snapshot(items: Any, *, label: str = "", taken_at: str = "") -> Snapshot:
    """Assemble a snapshot from loosely shaped dict rows.

    A row is a host row (``host`` plus any of ``ips``, ``cnames``, ``ports``,
    ``tech``, ``status``, ``title``, ``headers``), a URL row (``url`` plus any
    of ``method``, ``status``, ``content_type``, ``content_length``, ``title``,
    ``body_hash``, ``tech``, ``params``, ``headers``), an endpoint row
    (``method`` and ``family`` or ``url``), a JavaScript row (``kind: "js"``,
    ``url``, ``hash``) or a finding row (``fingerprint``, or ``title`` / ``url``
    / ``cwe_id`` from which one is derived).  ``kind`` may name the row type;
    otherwise it is inferred from the keys.  The store's field names
    (``response_status``, ``response_body_hash``, ``response_headers`` as JSON
    text, nested ``evidence`` / ``probe``) are understood.

    A URL row also records its host and port, an endpoint (``GET`` when no
    method is given), its query parameter names and, for JavaScript responses,
    a ``js_files`` entry.  When a host or URL appears more than once, the last
    non-empty scalar wins and collections are merged.  Rows that are not
    mappings or carry no usable identifier are skipped and counted in
    ``Snapshot.skipped``; rows beyond a size cap are counted in
    ``Snapshot.truncated``.  ``taken_at`` is kept only if it looks like an ISO
    date or date-time.
    """
    builder = _Builder()
    if isinstance(items, dict):
        items = [items]
    elif isinstance(items, (str, bytes, bytearray)):
        items = [items]
    try:
        iterator = iter(items) if items is not None else iter(())
    except TypeError:
        iterator = iter(())
    for row in islice(iterator, MAX_ROWS):
        builder.add_row(row)
    for _ in islice(iterator, 1):
        builder._drop("rows")   # at least one row was left unread
    return builder.finish(label=label, taken_at=taken_at)


def merge_snapshots(a: Any, b: Any) -> Snapshot:
    """Union of two snapshots (for example two partial runs of the same day).

    Collections are merged; where both hold a scalar for the same host or URL
    (status, title, body hash, header set, JavaScript hash), ``b`` wins.  The
    label and time are those of ``b`` when set, otherwise those of ``a``.
    """
    first, second = _ensure(a), _ensure(b)
    builder = _Builder()
    builder.load(first.to_dict())
    builder.load(second.to_dict())
    return builder.finish(label=second.label or first.label,
                          taken_at=second.taken_at or first.taken_at)


def snapshot_stats(snapshot: Any) -> dict:
    """Counts describing one snapshot (JSON-safe, stable ordering)."""
    snap = _ensure(snapshot)
    status_classes: dict = {}
    content_types: dict = {}
    for record in snap.urls.values():
        status = record["status"]
        key = f"{status // 100}xx" if status is not None else "unknown"
        status_classes[key] = status_classes.get(key, 0) + 1
        if record["content_type"]:
            content_types[record["content_type"]] = content_types.get(record["content_type"], 0) + 1
    tech: dict = {}
    ports: dict = {}
    with_dns = with_cname = 0
    for record in snap.hosts.values():
        for entry in record["tech"]:
            name = _tech_parts(entry)[0]
            tech[name] = tech.get(name, 0) + 1
        for port in record["ports"]:
            ports[port] = ports.get(port, 0) + 1
        with_dns += bool(record["ips"] or record["cnames"])
        with_cname += bool(record["cnames"])
    methods: dict = {}
    families = set()
    for endpoint in snap.endpoints:
        method, _, family = endpoint.partition(" ")
        methods[method] = methods.get(method, 0) + 1
        families.add(family)

    def top(counter: dict, limit: int = 20) -> dict:
        ranked = sorted(counter.items(), key=lambda kv: (-kv[1], str(kv[0])))[:limit]
        return {str(key): count for key, count in ranked}

    return {
        "label": snap.label,
        "taken_at": snap.taken_at,
        "hosts": len(snap.hosts),
        "hosts_with_dns": with_dns,
        "hosts_with_cname": with_cname,
        "urls": len(snap.urls),
        "endpoints": len(snap.endpoints),
        "endpoint_families": len(families),
        "state_changing_endpoints": sum(methods.get(m, 0) for m in _STATE_CHANGING),
        "param_families": len(snap.params),
        "param_names": sum(len(names) for names in snap.params.values()),
        "js_files": len(snap.js_files),
        "hosts_with_headers": len(snap.headers),
        "findings": len(snap.findings),
        "status_classes": dict(sorted(status_classes.items())),
        "methods": dict(sorted(methods.items())),
        "content_types": top(content_types),
        "technologies": top(tech),
        "ports": top(ports),
        "skipped": snap.skipped,
        "truncated": dict(sorted(snap.truncated.items())),
    }


# ---------------------------------------------------------------------------
# Diff
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DiffOptions:
    """Tuning for :func:`diff_snapshots` (out-of-range values are clamped)."""

    length_tolerance: float = 0.10      # relative length change ignored when hashes are unknown
    length_min_delta: int = 64          # absolute length change (bytes) that is always ignored
    hash_only_changes: bool = True      # report a hash change whose length stayed within tolerance
    compare_titles: bool = True
    max_items: int = 2000               # entries kept per category (counts stay exact)

    def __post_init__(self):
        tolerance = self.length_tolerance
        if isinstance(tolerance, bool) or not isinstance(tolerance, (int, float)) \
                or tolerance != tolerance:
            tolerance = 0.10
        object.__setattr__(self, "length_tolerance", min(max(float(tolerance), 0.0), 10.0))
        delta = _int(self.length_min_delta, 0, 2 ** 40)
        object.__setattr__(self, "length_min_delta", 64 if delta is None else delta)
        limit = _int(self.max_items, 0, 100_000)
        object.__setattr__(self, "max_items", 2000 if limit is None else limit)
        object.__setattr__(self, "hash_only_changes", bool(self.hash_only_changes))
        object.__setattr__(self, "compare_titles", bool(self.compare_titles))


_DIFF_LISTS = (
    "new_hosts", "removed_hosts", "ip_changes", "cname_changes", "new_ports", "closed_ports",
    "new_urls", "removed_urls", "content_changes", "title_changes",
    "new_tech", "removed_tech", "tech_version_changes",
    "new_endpoints", "removed_endpoints", "new_params", "removed_params",
    "new_js", "changed_js", "removed_js", "header_changes",
    "new_findings", "resolved_findings",
)


@dataclass
class SurfaceDiff:
    """Difference between two snapshots.  Lists are sorted and capped; ``counts`` is exact."""

    old_label: str = ""
    new_label: str = ""
    old_taken_at: str = ""
    new_taken_at: str = ""
    new_hosts: list = field(default_factory=list)             # host
    removed_hosts: list = field(default_factory=list)         # host
    ip_changes: list = field(default_factory=list)            # {host, added, removed}
    cname_changes: list = field(default_factory=list)         # {host, old, new, added, removed, dangling_review}
    new_ports: list = field(default_factory=list)             # {host, ports}
    closed_ports: list = field(default_factory=list)          # {host, ports}
    new_urls: list = field(default_factory=list)              # {url, status}
    removed_urls: list = field(default_factory=list)          # url
    status_changes: dict = field(default_factory=dict)        # "403 -> 200" -> [{target, scope, old, new}]
    content_changes: list = field(default_factory=list)       # {url, reason, old_length, new_length, ...}
    title_changes: list = field(default_factory=list)         # {target, scope, old, new}
    new_tech: list = field(default_factory=list)              # {host, tech}
    removed_tech: list = field(default_factory=list)          # {host, tech}
    tech_version_changes: list = field(default_factory=list)  # {host, name, old, new}
    new_endpoints: list = field(default_factory=list)         # {endpoint, method, family, new_family}
    removed_endpoints: list = field(default_factory=list)     # endpoint
    new_params: list = field(default_factory=list)            # {family, params, methods, state_changing}
    removed_params: list = field(default_factory=list)        # {family, params}
    new_js: list = field(default_factory=list)                # url
    changed_js: list = field(default_factory=list)            # {url, old, new}
    removed_js: list = field(default_factory=list)            # url
    header_changes: list = field(default_factory=list)        # {host, header, change, old, new}
    new_findings: list = field(default_factory=list)          # fingerprint
    resolved_findings: list = field(default_factory=list)     # fingerprint
    transition_counts: dict = field(default_factory=dict)     # "403 -> 200" -> exact count
    counts: dict = field(default_factory=dict)
    truncated: dict = field(default_factory=dict)             # category -> entries not listed

    @property
    def total(self) -> int:
        return int(self.counts.get("total", 0))

    @property
    def is_empty(self) -> bool:
        return self.total == 0

    def to_dict(self) -> dict:
        result: dict = {
            "old": {"label": self.old_label, "taken_at": self.old_taken_at},
            "new": {"label": self.new_label, "taken_at": self.new_taken_at},
            "total": self.total,
            "counts": dict(self.counts),
        }
        for name in _DIFF_LISTS:
            result[name] = [dict(e) if isinstance(e, dict) else e for e in getattr(self, name)]
        result["status_changes"] = {
            transition: [dict(e) for e in entries]
            for transition, entries in sorted(self.status_changes.items())
        }
        result["transition_counts"] = dict(sorted(self.transition_counts.items()))
        result["truncated"] = dict(sorted(self.truncated.items()))
        return result


def _status_label(code: int) -> str:
    return str(code) if code in _EXACT_STATUS else f"{code // 100}xx"


def _admin_like(target: str) -> bool:
    """Management-looking host or path (the query string and the TLD are ignored)."""
    text = target.partition("://")[2] or target
    text = text.partition("?")[0][:600].lower()
    host, slash, path = text.partition("/")
    host = host.rpartition(".")[0] or host
    return _ADMIN_RE.search(host + slash + path) is not None


def _reachable(status: Optional[int]) -> bool:
    return status is not None and 200 <= status < 300


def _cap(entries: list, limit: int, name: str, truncated: dict,
         interest: Optional[Callable] = None) -> list:
    """Shorten a sorted list to ``limit`` entries, keeping the most review-worthy ones."""
    if len(entries) <= limit:
        return entries
    truncated[name] = len(entries) - limit
    if interest is None:
        return entries[:limit]
    order = sorted(range(len(entries)), key=lambda i: (-interest(entries[i]), i))[:limit]
    return [entries[i] for i in sorted(order)]


def _new_url_interest(entry: dict) -> int:
    return 2 * _admin_like(entry["url"]) + _reachable(entry["status"])


def _status_interest(entry: dict) -> int:
    return _score_status(entry)[1]


def _tech_map(entries: list) -> dict:
    result: dict = {}
    for entry in entries:
        name, version = _tech_parts(entry)
        result.setdefault(name, set()).add(version)
    return result


def _csp_parts(value: str) -> tuple:
    lowered = value.lower()
    tokens = set(lowered.replace(";", " ").replace(",", " ").split())
    directives = {part.split()[0] for part in lowered.split(";") if part.split()}
    return tokens, directives


def _hsts_parts(value: str) -> tuple:
    lowered = value.lower()
    match = _MAX_AGE_RE.search(lowered)
    return (int(match.group(1)) if match else None), "includesubdomains" in lowered


def _header_weakened(name: str, old: str, new: str) -> bool:
    """Whether a changed header value is weaker by a small set of documented rules."""
    old_low, new_low = old.lower().strip(), new.lower().strip()
    if name == "strict-transport-security":
        old_age, old_sub = _hsts_parts(old)
        new_age, new_sub = _hsts_parts(new)
        if new_age is None or new_age == 0:
            return old_age not in (None, 0)
        return (old_age is not None and new_age < old_age) or (old_sub and not new_sub)
    if name == "content-security-policy":
        old_tokens, old_directives = _csp_parts(old)
        new_tokens, new_directives = _csp_parts(new)
        if any(t in new_tokens and t not in old_tokens for t in _CSP_WEAK_TOKENS):
            return True
        return any(d in old_directives and d not in new_directives for d in _CSP_KEY_DIRECTIVES)
    if name == "x-frame-options":
        strict = ("deny", "sameorigin")
        return old_low in strict and (new_low not in strict or (old_low, new_low) == strict)
    if name == "x-content-type-options":
        return old_low == "nosniff" and new_low != "nosniff"
    if name == "referrer-policy":
        old_rank = _REFERRER_RANK.get(old_low.split(",")[-1].strip())
        new_rank = _REFERRER_RANK.get(new_low.split(",")[-1].strip())
        return old_rank is not None and (new_rank is None or new_rank > old_rank)
    if name in ("cross-origin-opener-policy", "cross-origin-embedder-policy",
                "cross-origin-resource-policy"):
        loose = ("unsafe-none", "cross-origin")
        return not old_low.startswith(loose) and new_low.startswith(loose)
    if name == "access-control-allow-origin":
        return new_low in ("*", "null") and old_low not in ("*", "null")
    if name == "access-control-allow-credentials":
        return new_low == "true" and old_low != "true"
    return False


def _header_added_kind(name: str, new: str) -> str:
    lowered = new.lower().strip()
    if name == "access-control-allow-origin" and lowered in ("*", "null"):
        return "weakened"
    if name == "access-control-allow-credentials" and lowered == "true":
        return "weakened"
    return "added"


def diff_snapshots(old: Any, new: Any, *, options: Optional[DiffOptions] = None) -> SurfaceDiff:
    """What ``new`` shows that ``old`` did not, and the other way round.

    Both arguments may be :class:`Snapshot` objects or snapshot dicts; anything
    else raises ``TypeError`` (a non-mapping dict payload raises ``ValueError``
    from :meth:`Snapshot.from_dict`).  ``options`` must be a
    :class:`DiffOptions` or ``None``.
    """
    if options is None:
        options = DiffOptions()
    elif not isinstance(options, DiffOptions):
        raise TypeError("options must be a DiffOptions instance")
    a, b = _ensure(old), _ensure(new)
    limit = options.max_items
    truncated: dict = {}
    counts: dict = {}
    diff = SurfaceDiff(old_label=a.label, new_label=b.label,
                       old_taken_at=a.taken_at, new_taken_at=b.taken_at)
    transitions: dict = {}
    titles: list = []

    def transition(target: str, scope: str, before: Optional[int], after: Optional[int]) -> None:
        if before is None or after is None or before == after:
            return
        key = f"{_status_label(before)} -> {_status_label(after)}"
        transitions.setdefault(key, []).append(
            {"target": target, "scope": scope, "old": before, "new": after})

    def title(target: str, scope: str, before: str, after: str) -> None:
        if options.compare_titles and before and after and before != after:
            titles.append({"target": target, "scope": scope, "old": before, "new": after})

    # -- hosts -------------------------------------------------------------
    new_hosts, ip_changes, cname_changes = [], [], []
    new_ports, closed_ports = [], []
    new_tech, removed_tech, version_changes = [], [], []
    for host in sorted(b.hosts):
        after = b.hosts[host]
        before = a.hosts.get(host)
        if before is None:
            new_hosts.append(host)
            continue
        if before == after:
            continue
        if (before["ips"] or before["cnames"]) and (after["ips"] or after["cnames"]):
            if before["ips"] and after["ips"] and before["ips"] != after["ips"]:
                ip_changes.append({
                    "host": host,
                    "added": [i for i in after["ips"] if i not in before["ips"]],
                    "removed": [i for i in before["ips"] if i not in after["ips"]],
                })
            if before["cnames"] != after["cnames"]:
                added = [c for c in after["cnames"] if c not in before["cnames"]]
                cname_changes.append({
                    "host": host, "old": list(before["cnames"]), "new": list(after["cnames"]),
                    "added": added,
                    "removed": [c for c in before["cnames"] if c not in after["cnames"]],
                    # A target that was not there before may point at a resource
                    # that no longer exists; only a resolver can tell.
                    "dangling_review": bool(added),
                })
        if before["ports"] and after["ports"] and before["ports"] != after["ports"]:
            opened = [p for p in after["ports"] if p not in before["ports"]]
            closed = [p for p in before["ports"] if p not in after["ports"]]
            if opened:
                new_ports.append({"host": host, "ports": opened})
            if closed:
                closed_ports.append({"host": host, "ports": closed})
        if before["tech"] != after["tech"]:
            old_map, new_map = _tech_map(before["tech"]), _tech_map(after["tech"])
            for name in sorted(new_map):
                if name not in old_map:
                    for version in sorted(new_map[name]):
                        new_tech.append({"host": host,
                                         "tech": f"{name}/{version}" if version else name})
                elif old_map[name] != new_map[name] \
                        and any(old_map[name]) and any(new_map[name]):
                    version_changes.append({
                        "host": host, "name": name,
                        "old": ", ".join(sorted(v for v in old_map[name] if v)),
                        "new": ", ".join(sorted(v for v in new_map[name] if v)),
                    })
            if after["tech"]:
                for name in sorted(old_map):
                    if name not in new_map:
                        for version in sorted(old_map[name]):
                            removed_tech.append({"host": host,
                                                 "tech": f"{name}/{version}" if version else name})
        transition(host, "host", before["status"], after["status"])
        title(host, "host", before["title"], after["title"])
    removed_hosts = sorted(h for h in a.hosts if h not in b.hosts)

    # -- URLs --------------------------------------------------------------
    new_urls, content_changes = [], []
    old_urls = a.urls
    tolerance, min_delta = options.length_tolerance, options.length_min_delta
    for url, after in b.urls.items():
        before = old_urls.get(url)
        if before is None:
            new_urls.append({"url": url, "status": after["status"]})
            continue
        if before == after:
            continue
        transition(url, "url", before["status"], after["status"])
        title(url, "url", before["title"], after["title"])
        old_len, new_len = before["content_length"], after["content_length"]
        beyond = None
        if old_len is not None and new_len is not None:
            delta = abs(new_len - old_len)
            beyond = delta > max(min_delta, tolerance * max(old_len, new_len))
        reason = ""
        if before["body_hash"] and after["body_hash"]:
            if before["body_hash"] != after["body_hash"] \
                    and (options.hash_only_changes or beyond is not False):
                reason = "body_hash"
        elif beyond:
            reason = "content_length"
        if reason:
            content_changes.append({
                "url": url, "reason": reason,
                "old_length": old_len, "new_length": new_len,
                "old_hash": before["body_hash"], "new_hash": after["body_hash"],
                "length_beyond_tolerance": bool(beyond),
            })
    new_urls.sort(key=lambda e: e["url"])
    content_changes.sort(key=lambda e: e["url"])
    removed_urls = sorted(u for u in old_urls if u not in b.urls)

    # -- endpoints and parameters -----------------------------------------
    old_families = {e.partition(" ")[2] for e in a.endpoints}
    new_endpoints = []
    for endpoint in sorted(b.endpoints - a.endpoints):
        method, _, family = endpoint.partition(" ")
        new_endpoints.append({"endpoint": endpoint, "method": method, "family": family,
                              "new_family": family not in old_families})
    removed_endpoints = sorted(a.endpoints - b.endpoints)
    new_params, removed_params = [], []
    params_on_new_families = 0
    methods_by_family: Optional[dict] = None
    for family in sorted(b.params):
        names = b.params[family]
        before_names = a.params.get(family)
        if before_names is None:
            if family not in old_families:
                params_on_new_families += len(names)
                continue
            added = sorted(names)
        else:
            added = sorted(names - before_names)
        if not added:
            continue
        if methods_by_family is None:
            methods_by_family = {}
            for endpoint in b.endpoints:
                method, _, fam = endpoint.partition(" ")
                methods_by_family.setdefault(fam, set()).add(method)
        methods = sorted(methods_by_family.get(family, ()))
        new_params.append({"family": family, "params": added, "methods": methods,
                           "state_changing": any(m in _STATE_CHANGING for m in methods)})
    for family in sorted(a.params):
        after_names = b.params.get(family)
        if after_names is None:
            continue
        gone = sorted(a.params[family] - after_names)
        if gone:
            removed_params.append({"family": family, "params": gone})

    # -- JavaScript --------------------------------------------------------
    new_js, changed_js = [], []
    for url in sorted(b.js_files):
        if url not in a.js_files:
            new_js.append(url)
            continue
        before_hash, after_hash = a.js_files[url], b.js_files[url]
        if before_hash and after_hash and before_hash != after_hash:
            changed_js.append({"url": url, "old": before_hash, "new": after_hash})
    removed_js = sorted(u for u in a.js_files if u not in b.js_files)

    # -- security headers --------------------------------------------------
    header_changes = []
    for host in sorted(b.headers):
        if host not in a.headers:
            continue
        before, after = a.headers[host], b.headers[host]
        if before == after:
            continue
        for name in sorted(set(before) | set(after)):
            old_value, new_value = before.get(name, ""), after.get(name, "")
            if old_value == new_value:
                continue
            if not new_value:
                change = "removed" if name in _RELAXING_HEADERS else "dropped"
            elif not old_value:
                change = _header_added_kind(name, new_value)
            else:
                change = "weakened" if _header_weakened(name, old_value, new_value) else "changed"
            header_changes.append({"host": host, "header": name, "change": change,
                                   "old": old_value, "new": new_value})

    new_findings = sorted(b.findings - a.findings)
    resolved_findings = sorted(a.findings - b.findings)
    titles.sort(key=lambda e: (e["scope"], e["target"]))

    # -- exact counts, then caps ------------------------------------------
    counts.update({
        "new_hosts": len(new_hosts), "removed_hosts": len(removed_hosts),
        "ip_changes": len(ip_changes), "cname_changes": len(cname_changes),
        "dangling_review": sum(1 for c in cname_changes if c["dangling_review"]),
        "new_ports": sum(len(e["ports"]) for e in new_ports),
        "closed_ports": sum(len(e["ports"]) for e in closed_ports),
        "new_urls": len(new_urls), "removed_urls": len(removed_urls),
        "status_changes": sum(len(v) for v in transitions.values()),
        "content_changes": len(content_changes), "title_changes": len(titles),
        "new_tech": len(new_tech), "removed_tech": len(removed_tech),
        "tech_version_changes": len(version_changes),
        "new_endpoints": len(new_endpoints),
        "new_endpoint_families": len({e["family"] for e in new_endpoints if e["new_family"]}),
        "removed_endpoints": len(removed_endpoints),
        "new_params": sum(len(e["params"]) for e in new_params),
        "params_on_new_families": params_on_new_families,
        "removed_params": sum(len(e["params"]) for e in removed_params),
        "new_js": len(new_js), "changed_js": len(changed_js), "removed_js": len(removed_js),
        "header_changes": len(header_changes),
        "header_dropped": sum(1 for h in header_changes if h["change"] == "dropped"),
        "header_weakened": sum(1 for h in header_changes if h["change"] == "weakened"),
        "new_findings": len(new_findings), "resolved_findings": len(resolved_findings),
    })
    derived = {"dangling_review", "new_endpoint_families", "params_on_new_families",
               "header_dropped", "header_weakened"}
    counts["total"] = sum(v for k, v in counts.items() if k not in derived)

    diff.new_hosts = _cap(new_hosts, limit, "new_hosts", truncated,
                          lambda h: int(_admin_like(h)))
    diff.removed_hosts = _cap(removed_hosts, limit, "removed_hosts", truncated)
    diff.ip_changes = _cap(ip_changes, limit, "ip_changes", truncated)
    diff.cname_changes = _cap(cname_changes, limit, "cname_changes", truncated,
                              lambda e: int(e["dangling_review"]))
    diff.new_ports = _cap(new_ports, limit, "new_ports", truncated)
    diff.closed_ports = _cap(closed_ports, limit, "closed_ports", truncated)
    diff.new_urls = _cap(new_urls, limit, "new_urls", truncated, _new_url_interest)
    diff.removed_urls = _cap(removed_urls, limit, "removed_urls", truncated)
    for key in sorted(transitions):
        entries = sorted(transitions[key], key=lambda e: (e["scope"], e["target"]))
        diff.transition_counts[key] = len(entries)
        diff.status_changes[key] = _cap(entries, limit, f"status_changes[{key}]", truncated,
                                        _status_interest)
    diff.content_changes = _cap(content_changes, limit, "content_changes", truncated,
                                lambda e: int(e["length_beyond_tolerance"]))
    diff.title_changes = _cap(titles, limit, "title_changes", truncated)
    diff.new_tech = _cap(new_tech, limit, "new_tech", truncated)
    diff.removed_tech = _cap(removed_tech, limit, "removed_tech", truncated)
    diff.tech_version_changes = _cap(version_changes, limit, "tech_version_changes", truncated)
    diff.new_endpoints = _cap(new_endpoints, limit, "new_endpoints", truncated,
                              lambda e: 2 * e["new_family"] + (e["method"] in _STATE_CHANGING))
    diff.removed_endpoints = _cap(removed_endpoints, limit, "removed_endpoints", truncated)
    diff.new_params = _cap(new_params, limit, "new_params", truncated,
                           lambda e: int(e["state_changing"]))
    diff.removed_params = _cap(removed_params, limit, "removed_params", truncated)
    diff.new_js = _cap(new_js, limit, "new_js", truncated)
    diff.changed_js = _cap(changed_js, limit, "changed_js", truncated)
    diff.removed_js = _cap(removed_js, limit, "removed_js", truncated)
    diff.header_changes = _cap(header_changes, limit, "header_changes", truncated,
                               lambda e: {"dropped": 2, "weakened": 2}.get(e["change"], 0))
    diff.new_findings = _cap(new_findings, limit, "new_findings", truncated)
    diff.resolved_findings = _cap(resolved_findings, limit, "resolved_findings", truncated)
    diff.counts = counts
    diff.truncated = dict(sorted(truncated.items()))
    return diff


# ---------------------------------------------------------------------------
# Ranking
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Change:
    """One change with its review score (0-100) and the reason for that score."""

    kind: str                     # stable machine id, e.g. "status.access-opened"
    target: str                   # host, URL, family or fingerprint
    score: int
    reason: str
    detail: dict = field(default_factory=dict)

    @property
    def severity(self) -> str:
        """Review priority derived from the score; never a verdict."""
        if self.score >= 85:
            return "high"
        if self.score >= 60:
            return "medium"
        if self.score >= 35:
            return "low"
        return "info"

    def to_dict(self) -> dict:
        return {"kind": self.kind, "target": self.target, "score": self.score,
                "severity": self.severity, "reason": self.reason, "detail": dict(self.detail)}


def _score_status(entry: dict) -> tuple:
    """(kind, score, reason) for one status transition."""
    old, new, target = entry["old"], entry["new"], entry["target"]
    admin = _admin_like(target)
    where = "admin-looking path" if entry["scope"] == "url" else "admin-looking host"
    if old in (401, 403) and 200 <= new < 300:
        if admin:
            return ("status.access-opened", 95,
                    f"{where} answered {old} before and answers {new} now")
        return ("status.access-opened", 88,
                f"status changed from {old} to {new}: the access boundary is no longer observed")
    if old in (301, 302, 303, 307, 308) and 200 <= new < 300:
        if admin:
            return ("status.access-opened", 85,
                    f"{where} redirected ({old}) before and answers {new} now")
        return ("status.redirect-gone", 55, f"redirect ({old}) replaced by a direct {new} answer")
    if old in (404, 410) and 200 <= new < 300:
        if admin:
            return "status.appeared", 90, f"{where} is newly reachable ({old} before, {new} now)"
        return "status.appeared", 60, f"status changed from {old} to {new}: content appeared"
    if old in (401, 403) and 300 <= new < 400:
        return "status.changed", 60, f"status changed from {old} to a redirect ({new})"
    if 500 <= new < 600:
        return "status.server-error", 50, f"server error {new} is now observed ({old} before)"
    if new in (401, 403) and 200 <= old < 400:
        return "status.access-closed", 40, f"status changed from {old} to {new}: access boundary observed"
    if 500 <= old < 600:
        return "status.changed", 30, f"server error {old} is no longer observed ({new} now)"
    return "status.changed", 20, f"status changed from {old} to {new}"


def rank_changes(diff: SurfaceDiff, *, limit: Optional[int] = None) -> list[Change]:
    """All listed changes, most review-worthy first, each with a stated reason.

    Scores are fixed per kind of change: a newly reachable admin-looking path
    and an auth-looking status transition (401/403 to 2xx) rank highest, then
    new hosts, changed CNAME targets, new parameters on state-changing
    families, dropped or weakened security headers, new JavaScript files and
    technology version changes.  Ties are broken by kind and target.
    """
    if not isinstance(diff, SurfaceDiff):
        raise TypeError("expected a SurfaceDiff")
    out: list = []
    add = out.append
    for host in diff.new_hosts:
        if _admin_like(host):
            add(Change("host.new", host, 85, "new host with a management-looking name"))
        else:
            add(Change("host.new", host, 80, "new host observed"))
    for host in diff.removed_hosts:
        add(Change("host.removed", host, 20, "host no longer observed"))
    for entry in diff.cname_changes:
        detail = {"old": entry["old"], "new": entry["new"]}
        if entry["dangling_review"]:
            add(Change("dns.cname-changed", entry["host"], 75,
                       "CNAME target changed: review for a dangling record", detail))
        else:
            add(Change("dns.cname-changed", entry["host"], 40, "CNAME record removed", detail))
    for entry in diff.ip_changes:
        add(Change("dns.ip-changed", entry["host"], 30, "resolved addresses changed",
                   {"added": entry["added"], "removed": entry["removed"]}))
    for entry in diff.new_ports:
        web_only = all(p in (80, 443) for p in entry["ports"])
        add(Change("port.new", entry["host"], 45 if web_only else 62,
                   "new open port observed", {"ports": entry["ports"]}))
    for entry in diff.closed_ports:
        add(Change("port.closed", entry["host"], 15, "port no longer observed",
                   {"ports": entry["ports"]}))
    for entry in diff.new_urls:
        url, status = entry["url"], entry["status"]
        detail = {"status": status}
        if _admin_like(url):
            if _reachable(status):
                add(Change("url.new-admin", url, 85,
                           f"admin-looking path is newly observed and reachable (status {status})",
                           detail))
            else:
                add(Change("url.new-admin", url, 45, "admin-looking path newly observed", detail))
        elif _reachable(status):
            add(Change("url.new", url, 30, f"new URL observed (status {status})", detail))
        else:
            add(Change("url.new", url, 20, "new URL observed", detail))
    for url in diff.removed_urls:
        add(Change("url.removed", url, 5, "URL no longer observed"))
    for key, entries in diff.status_changes.items():
        for entry in entries:
            kind, score, reason = _score_status(entry)
            add(Change(kind, entry["target"], score, reason,
                       {"transition": key, "old": entry["old"], "new": entry["new"],
                        "scope": entry["scope"]}))
    for entry in diff.content_changes:
        detail = {"old_length": entry["old_length"], "new_length": entry["new_length"]}
        if entry["reason"] == "content_length":
            add(Change("content.changed", entry["url"], 30,
                       "content length changed beyond the tolerance", detail))
        elif entry["length_beyond_tolerance"]:
            add(Change("content.changed", entry["url"], 32,
                       "body hash and content length changed", detail))
        else:
            add(Change("content.changed", entry["url"], 22, "body hash changed", detail))
    for entry in diff.title_changes:
        add(Change("title.changed", entry["target"], 35 if entry["scope"] == "host" else 30,
                   "page title changed", {"old": entry["old"], "new": entry["new"]}))
    for entry in diff.tech_version_changes:
        add(Change("tech.version-changed", entry["host"], 50,
                   f"technology version changed: {entry['name']}",
                   {"name": entry["name"], "old": entry["old"], "new": entry["new"]}))
    for entry in diff.new_tech:
        add(Change("tech.new", entry["host"], 35, f"new technology observed: {entry['tech']}",
                   {"tech": entry["tech"]}))
    for entry in diff.removed_tech:
        add(Change("tech.removed", entry["host"], 15,
                   f"technology no longer observed: {entry['tech']}", {"tech": entry["tech"]}))
    for entry in diff.new_endpoints:
        state = entry["method"] in _STATE_CHANGING
        detail = {"method": entry["method"], "new_family": entry["new_family"]}
        if entry["new_family"]:
            add(Change("endpoint.new", entry["family"], 60 if state else 50,
                       f"new endpoint family ({entry['method']})", detail))
        else:
            add(Change("endpoint.new", entry["family"], 55 if state else 40,
                       f"new method on an existing endpoint family ({entry['method']})", detail))
    for endpoint in diff.removed_endpoints:
        add(Change("endpoint.removed", endpoint.partition(" ")[2], 5,
                   f"endpoint no longer observed ({endpoint.partition(' ')[0]})"))
    for entry in diff.new_params:
        detail = {"params": entry["params"], "methods": entry["methods"]}
        if entry["state_changing"]:
            methods = "/".join(m for m in entry["methods"] if m in _STATE_CHANGING)
            add(Change("param.new-state-changing", entry["family"], 70,
                       f"new parameter on a state-changing family ({methods})", detail))
        else:
            add(Change("param.new", entry["family"], 45,
                       "new parameter on an existing endpoint family", detail))
    for entry in diff.removed_params:
        add(Change("param.removed", entry["family"], 5, "parameter no longer observed",
                   {"params": entry["params"]}))
    for url in diff.new_js:
        add(Change("js.new", url, 55, "new JavaScript file"))
    for entry in diff.changed_js:
        add(Change("js.changed", entry["url"], 45, "JavaScript file content changed",
                   {"old": entry["old"], "new": entry["new"]}))
    for url in diff.removed_js:
        add(Change("js.removed", url, 5, "JavaScript file no longer observed"))
    header_scores = {"dropped": 60, "weakened": 58, "changed": 20, "added": 10, "removed": 10}
    header_reasons = {
        "dropped": "security header dropped", "weakened": "security header weakened",
        "changed": "security header value changed", "added": "security header added",
        "removed": "header no longer sent",
    }
    for entry in diff.header_changes:
        add(Change(f"header.{entry['change']}", entry["host"], header_scores[entry["change"]],
                   f"{header_reasons[entry['change']]}: {entry['header']}",
                   {"header": entry["header"], "old": entry["old"], "new": entry["new"]}))
    for fingerprint in diff.new_findings:
        add(Change("finding.new", fingerprint, 65, "new finding fingerprint"))
    for fingerprint in diff.resolved_findings:
        add(Change("finding.resolved", fingerprint, 10, "finding fingerprint no longer present"))
    out.sort(key=lambda c: (-c.score, c.kind, c.target, c.reason))
    if limit is not None:
        out = out[: max(int(limit), 0)]
    return out


_SIGNAL_TITLES = {
    "host.new": "New host observed",
    "host.removed": "Host no longer observed",
    "dns.cname-changed": "CNAME record changed",
    "dns.ip-changed": "Resolved addresses changed",
    "port.new": "New open port observed",
    "port.closed": "Port no longer observed",
    "url.new": "New URL observed",
    "url.new-admin": "New admin-looking path observed",
    "url.removed": "URL no longer observed",
    "status.access-opened": "Access boundary no longer observed",
    "status.access-closed": "Access boundary now observed",
    "status.appeared": "Content appeared at a previously missing path",
    "status.redirect-gone": "Redirect no longer observed",
    "status.server-error": "Server error now observed",
    "status.changed": "Response status changed",
    "content.changed": "Response content changed",
    "title.changed": "Page title changed",
    "tech.new": "New technology observed",
    "tech.removed": "Technology no longer observed",
    "tech.version-changed": "Technology version changed",
    "endpoint.new": "New endpoint observed",
    "endpoint.removed": "Endpoint no longer observed",
    "param.new": "New parameter observed",
    "param.new-state-changing": "New parameter on a state-changing endpoint",
    "param.removed": "Parameter no longer observed",
    "js.new": "New JavaScript file observed",
    "js.changed": "JavaScript file changed",
    "js.removed": "JavaScript file no longer observed",
    "header.dropped": "Security header is missing since the last snapshot",
    "header.weakened": "Security header value is weaker than before",
    "header.changed": "Security header value changed",
    "header.added": "Security header added",
    "header.removed": "Header no longer sent",
    "finding.new": "New finding fingerprint",
    "finding.resolved": "Finding fingerprint no longer present",
}
# Observed facts (set membership) are more certain than heuristic readings.
_HEURISTIC_KINDS = frozenset({
    "url.new-admin", "status.access-opened", "status.appeared", "header.weakened",
    "dns.cname-changed", "content.changed", "param.new-state-changing",
})


def _compact(detail: dict) -> str:
    parts = []
    for key in sorted(detail):
        value = detail[key]
        if isinstance(value, (list, tuple)):
            value = ", ".join(str(v) for v in value[:8])
        if value is None or value == "":
            continue
        parts.append(f"{key}={value}")
    return "; ".join(parts)


def to_signals(diff: SurfaceDiff, *, top: int = 100) -> list[Signal]:
    """The ``top`` ranked changes as review signals, highest review interest first.

    Severity is a review priority derived from the change score; a signal
    states what was observed in two captures and is never a verdict.
    """
    count = 100
    if isinstance(top, int) and not isinstance(top, bool):
        count = min(max(top, 0), 10_000)
    signals = []
    for change in rank_changes(diff, limit=count):
        title = _SIGNAL_TITLES.get(change.kind, "Attack surface change observed")
        detail = {"score": change.score, "reason": change.reason}
        detail.update(change.detail)
        evidence = change.reason
        extra = _compact(change.detail)
        if extra:
            evidence = f"{evidence} ({extra})"
        signals.append(Signal(
            analyzer=ANALYZER,
            kind=f"{ANALYZER}.{change.kind}",
            title=clip(f"{title}: {change.target}", 240),
            severity=change.severity,
            confidence=0.6 if change.kind in _HEURISTIC_KINDS else 0.9,
            evidence=evidence,
            location=clip(change.target, 300),
            detail=detail,
        ))
    return signals


# ---------------------------------------------------------------------------
# Markdown digest
# ---------------------------------------------------------------------------

def _md_text(value: Any, limit: int = 200) -> str:
    """Untrusted free text with Markdown and HTML syntax neutralised."""
    text = _MD_ESCAPE_RE.sub(r"\\\1", clip(value, limit))
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _md_code(value: Any, limit: int = 300) -> str:
    """Untrusted identifier as an inline code span that the value cannot close."""
    text = clip(value, limit)
    if not text:
        return "` `"
    longest = run = 0
    for char in text:
        run = run + 1 if char == "`" else 0
        longest = max(longest, run)
    fence = "`" * (longest + 1)
    pad = " " if longest or text.startswith(" ") or text.endswith(" ") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


_COUNT_LABELS = (
    ("new_hosts", "New hosts"), ("removed_hosts", "Removed hosts"),
    ("ip_changes", "Hosts with changed addresses"),
    ("cname_changes", "Hosts with changed CNAME records"),
    ("dangling_review", "CNAME changes flagged for dangling-record review"),
    ("new_ports", "New ports"), ("closed_ports", "Closed ports"),
    ("new_urls", "New URLs"), ("removed_urls", "Removed URLs"),
    ("status_changes", "Status changes"), ("content_changes", "Content changes"),
    ("title_changes", "Title changes"),
    ("new_tech", "New technologies"), ("removed_tech", "Removed technologies"),
    ("tech_version_changes", "Technology version changes"),
    ("new_endpoints", "New endpoints"), ("new_endpoint_families", "New endpoint families"),
    ("removed_endpoints", "Removed endpoints"),
    ("new_params", "New parameters on existing families"),
    ("removed_params", "Removed parameters"),
    ("new_js", "New JavaScript files"), ("changed_js", "Changed JavaScript files"),
    ("removed_js", "Removed JavaScript files"),
    ("header_dropped", "Security headers dropped"),
    ("header_weakened", "Security headers weakened"),
    ("header_changes", "Security header changes (all)"),
    ("new_findings", "New findings"), ("resolved_findings", "Findings no longer present"),
)


def _md_section(lines: list, heading: str, entries: list, total: int, max_items: int,
                render: Callable) -> None:
    if not entries:
        return
    lines.append("")
    lines.append(f"## {heading} ({total})")
    lines.append("")
    for entry in entries[:max_items]:
        lines.append(f"- {render(entry)}")
    hidden = total - min(len(entries), max_items)
    if hidden > 0:
        lines.append(f"- ... and {hidden} more")


def render_markdown(diff: SurfaceDiff, *, max_items: int = 50) -> str:
    """A "what changed" digest.  Untrusted values are escaped or placed in code spans."""
    if not isinstance(diff, SurfaceDiff):
        raise TypeError("expected a SurfaceDiff")
    limit = _int(max_items, 0, 10_000)
    if limit is None:
        limit = 50
    counts = diff.counts
    lines = ["# Attack surface changes", ""]
    for name, label, taken in (("Old", diff.old_label, diff.old_taken_at),
                               ("New", diff.new_label, diff.new_taken_at)):
        shown = _md_text(label, MAX_LABEL_CHARS) if label else "(unlabelled)"
        lines.append(f"- {name} snapshot: {shown}" + (f" ({_md_text(taken, 48)})" if taken else ""))
    lines.append(f"- Total changes: {diff.total}")
    if diff.is_empty:
        lines += ["", "No changes between the two snapshots."]
        return "\n".join(lines) + "\n"

    lines += ["", "## Summary", "", "| Change | Count |", "| --- | ---: |"]
    for key, label in _COUNT_LABELS:
        if counts.get(key):
            lines.append(f"| {label} | {int(counts[key])} |")

    ranked = rank_changes(diff, limit=limit)
    if ranked:
        lines += ["", "## Review first", ""]
        for index, change in enumerate(ranked, 1):
            lines.append(f"{index}. **{change.score}** {_md_code(change.target)}: "
                         f"{_md_text(change.reason)}")

    def joined(values: Iterable) -> str:
        return ", ".join(_md_code(v, 80) for v in list(values)[:10])

    def section(heading: str, entries: list, key: str, render: Callable) -> None:
        _md_section(lines, heading, entries, int(counts.get(key, len(entries))), limit, render)

    section("New hosts", diff.new_hosts, "new_hosts", _md_code)
    section("Removed hosts", diff.removed_hosts, "removed_hosts", _md_code)
    _md_section(lines, "CNAME changes", diff.cname_changes, int(counts.get("cname_changes", 0)),
                limit, lambda e: f"{_md_code(e['host'])}: {joined(e['old']) or '(none)'} -> "
                                 f"{joined(e['new']) or '(none)'}"
                                 + (" (review for a dangling record)" if e["dangling_review"] else ""))
    _md_section(lines, "Address changes", diff.ip_changes, int(counts.get("ip_changes", 0)), limit,
                lambda e: f"{_md_code(e['host'])}: added {joined(e['added']) or '(none)'}, "
                          f"removed {joined(e['removed']) or '(none)'}")
    _md_section(lines, "New ports", diff.new_ports, len(diff.new_ports) + diff.truncated.get(
        "new_ports", 0), limit, lambda e: f"{_md_code(e['host'])}: {joined(e['ports'])}")
    _md_section(lines, "Closed ports", diff.closed_ports, len(diff.closed_ports)
                + diff.truncated.get("closed_ports", 0), limit,
                lambda e: f"{_md_code(e['host'])}: {joined(e['ports'])}")
    for key in sorted(diff.status_changes):
        _md_section(lines, f"Status {key}", diff.status_changes[key],
                    int(diff.transition_counts.get(key, 0)), limit,
                    lambda e: f"{_md_code(e['target'])} ({e['old']} -> {e['new']})")
    section("New URLs", diff.new_urls, "new_urls",
            lambda e: _md_code(e["url"]) + (f" ({e['status']})" if e["status"] is not None else ""))
    section("Removed URLs", diff.removed_urls, "removed_urls", _md_code)
    section("Content changes", diff.content_changes, "content_changes",
            lambda e: f"{_md_code(e['url'])}: {e['reason'].replace('_', ' ')} "
                      f"({e['old_length']} -> {e['new_length']} bytes)")
    section("Title changes", diff.title_changes, "title_changes",
            lambda e: f"{_md_code(e['target'])}: {_md_text(e['old'])} -> {_md_text(e['new'])}")
    section("Technology version changes", diff.tech_version_changes, "tech_version_changes",
            lambda e: f"{_md_code(e['host'])}: {_md_code(e['name'], 80)} "
                      f"{_md_code(e['old'], 80)} -> {_md_code(e['new'], 80)}")
    section("New technologies", diff.new_tech, "new_tech",
            lambda e: f"{_md_code(e['host'])}: {_md_code(e['tech'], 100)}")
    section("Removed technologies", diff.removed_tech, "removed_tech",
            lambda e: f"{_md_code(e['host'])}: {_md_code(e['tech'], 100)}")
    section("New endpoints", diff.new_endpoints, "new_endpoints",
            lambda e: _md_code(e["endpoint"]) + (" (new family)" if e["new_family"] else ""))
    _md_section(lines, "New parameters on existing families", diff.new_params,
                len(diff.new_params) + diff.truncated.get("new_params", 0), limit,
                lambda e: f"{_md_code(e['family'])}: {joined(e['params'])}"
                          + (" (state-changing)" if e["state_changing"] else ""))
    section("New JavaScript files", diff.new_js, "new_js", _md_code)
    section("Changed JavaScript files", diff.changed_js, "changed_js",
            lambda e: _md_code(e["url"]))
    section("Security header changes", diff.header_changes, "header_changes",
            lambda e: f"{_md_code(e['host'])}: {_md_code(e['header'], 80)} {e['change']}"
                      + (f" ({_md_text(e['old'], 120) or 'absent'} -> "
                         f"{_md_text(e['new'], 120) or 'absent'})"))
    section("New findings", diff.new_findings, "new_findings", _md_code)
    section("Findings no longer present", diff.resolved_findings, "resolved_findings", _md_code)
    if diff.truncated:
        lines += ["", "Some lists were shortened; the counts above are exact."]
    return "\n".join(lines) + "\n"
