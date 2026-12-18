"""Passive SSRF review-surface map from captured requests.

This analyzer reads requests the operator has ALREADY captured (a URL, a body,
a header set) and points out the inputs a reviewer should look at first when
checking for server-side request forgery: parameters, body fields and headers
whose *name* or *value* looks like a URL, a hostname, an IP address or a
file / image / webhook reference, and any value that already points at an
internal-looking host (loopback, link-local, RFC-1918 private ranges, a cloud
metadata endpoint, an ``.internal`` name, and the like).

It sends nothing, resolves nothing and fetches nothing.
Signals are review priorities, never verdicts: the analyzer only flags the
researcher's own captured inputs so a human can replay them by hand and watch
where (if anywhere) the server connects. It deliberately does NOT invent SSRF
payloads or internal URLs to try — a value shown in ``evidence`` is one the
operator already captured, redacted, not a crafted attack string.

What is reported
----------------
* ``ssrf_surface.cloud-metadata-host`` — a captured value targets a known cloud
  instance-metadata endpoint (highest review priority).
* ``ssrf_surface.internal-host`` — a value targets a loopback, link-local,
  private, shared-CGNAT, unspecified, reserved or ``.internal``/``.local`` host.
* ``ssrf_surface.non-http-scheme-url`` — a value uses a non-``http(s)`` scheme
  that is often abused for SSRF (``file``, ``gopher``, ``dict``, ``ftp`` …).
* ``ssrf_surface.url-value`` — a value is a full or scheme-relative URL.
* ``ssrf_surface.host-value`` — a value is a bare hostname / IP in a field whose
  name suggests a request target.
* ``ssrf_surface.url-named-field`` — the field name suggests a URL / fetch
  target although the captured value is not URL-shaped.

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that the server performs a request with the value.
* A value pointing at an internal host may simply be the application's normal
  behaviour; it is flagged because it is worth a manual look, not because it is
  wrong.
* Host classification is a small built-in heuristic over :mod:`ipaddress` plus a
  short list of metadata hosts and internal TLDs; it is not exhaustive.
* Credential-named fields and credential-shaped values are never emitted, and
  user-info / token query parameters inside a URL value are redacted.
* Input is bounded (requests, headers, body, field counts); anything past a cap
  is dropped and recorded with an ``ssrf_surface.input-truncated`` signal.
"""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import unquote, unquote_plus, urlsplit

from raven.analyzers.base import Signal, bound, clip, redact, sort_signals
from raven.importers.base import SENSITIVE_HEADERS

__all__ = [
    "ANALYZER",
    "CapturedRequest",
    "KINDS",
    "MAX_BODY_CHARS",
    "MAX_FIELDS",
    "MAX_HEADERS",
    "MAX_REQUESTS",
    "MAX_SIGNALS",
    "URL_NAME_KEYWORDS",
    "analyze_ssrf_surface",
]

ANALYZER = "ssrf_surface"

KINDS = (
    "ssrf_surface.cloud-metadata-host",
    "ssrf_surface.internal-host",
    "ssrf_surface.non-http-scheme-url",
    "ssrf_surface.url-value",
    "ssrf_surface.host-value",
    "ssrf_surface.url-named-field",
    "ssrf_surface.input-truncated",
)

# ----------------------------------------------------------------- input caps
MAX_REQUESTS = 2_000
MAX_HEADERS = 200
MAX_HEADER_NAME_CHARS = 128
MAX_HEADER_VALUE_CHARS = 8_192
MAX_URL_CHARS = 16_384
MAX_BODY_CHARS = 1_000_000
MAX_VALUE_CHARS = 4_096
MAX_FIELDS = 500
MAX_SIGNALS = 500
MAX_PAIRS = 500
MAX_PATH_SEGMENTS = 40
MAX_JSON_NODES = 5_000
MAX_JSON_DEPTH = 32
EVIDENCE_CHARS = 120

# --------------------------------------------------------- name-keyword lists
# Whole-word (camelCase / snake / kebab aware) matches. The brief's core list
# plus a tight set of close synonyms with clear request-target meaning.
URL_NAME_KEYWORDS = frozenset({
    # brief core
    "url", "uri", "callback", "webhook", "dest", "redirect", "image", "feed",
    "proxy", "host", "next", "return", "target",
    # close synonyms
    "urls", "uris", "href", "src", "source", "link", "links", "hook", "img",
    "avatar", "photo", "picture", "thumbnail", "thumb", "icon", "logo", "rss",
    "hostname", "domain", "returnto", "returnurl", "fetch", "remote",
    "endpoint", "origin", "site", "website", "forward", "goto", "continue",
    "upstream", "location", "resource", "load", "document", "pdf", "media",
    "destination", "redir", "redirecturl", "redirecturi", "callbackurl",
    "imageurl", "fileurl", "weburl", "sourceurl",
})
# Only long, unambiguous keywords are matched as substrings of a glued name
# (so "hostile" / "ghost" never match the short word "host").
_SUBSTRING_KEYWORDS = (
    "callback", "webhook", "redirect", "destination", "returnurl", "returnto",
    "imageurl", "thumbnail", "upstream", "endpoint", "avatarurl",
)

# Request headers worth reading for an SSRF review. Host / Referer / Origin are
# read only to notice an internal value; the override headers below are flagged
# even for an external value, because they commonly re-route a server request.
_HEADER_OVERRIDE = frozenset({
    "x-original-url", "x-rewrite-url", "x-forwarded-url", "x-proxy-url",
    "x-api-url", "x-upstream", "x-forwarded-host", "x-host", "destination",
})
_HEADER_SCANNED = _HEADER_OVERRIDE | frozenset({
    "host", "referer", "referrer", "origin", "forwarded",
})

# Non-http(s) URL schemes frequently abused for SSRF.
_SSRF_SCHEMES = frozenset({
    "file", "gopher", "dict", "ftp", "ftps", "sftp", "tftp", "ldap", "ldaps",
    "jar", "netdoc", "phar", "expect", "smb", "nfs", "redis", "mongodb", "unix",
})

# ------------------------------------------------------------- internal hosts
_META_IPS = frozenset(
    ipaddress.ip_address(addr) for addr in (
        "169.254.169.254", "100.100.100.200", "192.0.0.192", "fd00:ec2::254",
    )
)
_META_HOSTS = frozenset({
    "metadata.google.internal", "metadata.goog", "metadata",
    "instance-data", "instance-data.ec2.internal",
})
_INTERNAL_TLDS = (".internal", ".local", ".localdomain", ".intranet", ".lan",
                  ".home.arpa")
_SHARED_NET = ipaddress.ip_network("100.64.0.0/10")
_INTERNAL_CLASSES = frozenset({
    "loopback", "link-local", "private", "shared-address", "unspecified",
    "reserved", "internal-tld",
})

# --------------------------------------------------------------- credentials
_SENSITIVE_PARTS = ("token", "passw", "secret", "session", "sessid",
                    "credential", "apikey", "bearer", "signature", "passphrase",
                    "passcode", "csrf", "xsrf")
_SENSITIVE_WORDS = frozenset({
    "key", "keys", "pass", "pwd", "auth", "authorization", "cookie", "cookies",
    "jwt", "sid", "otp", "sig",
})
_SECRET_VALUE_PREFIXES = (
    "sk_" + "live_", "sk_" + "test_", "rk_" + "live_", "AK" + "IA", "AS" + "IA",
    "gh" + "p_", "gh" + "o_", "gh" + "s_", "gh" + "u_", "github_" + "pat_",
    "xox" + "b-", "xox" + "p-", "xox" + "a-", "xox" + "s-", "AI" + "za",
    "-----" + "BEGIN",
)
_SECRET_QUERY_KEY = re.compile(
    r"(?i)(access[_-]?token|refresh[_-]?token|id[_-]?token|token|api[_-]?key|"
    r"apikey|secret|session(?:id)?|sig|signature|password|passwd|pwd|auth|"
    r"code|jwt|key)=[^&#\s]+"
)
_SCHEME_AUTHORITY = re.compile(r"(?i)^[a-z][a-z0-9+.\-]*://")
_SCHEME_ONLY = re.compile(r"(?i)^([a-z][a-z0-9+.\-]*):(?![0-9/])")
_BARE_HOST = re.compile(r"[a-z0-9._\-]+")


def _name_words(name: str) -> list[str]:
    words: list[str] = []
    cur = ""
    for ch in str(name)[:128]:
        if ch.isalnum():
            if cur and ch.isupper() and not cur[-1].isupper():
                words.append(cur)
                cur = ch
            else:
                cur += ch
        elif cur:
            words.append(cur)
            cur = ""
    if cur:
        words.append(cur)
    return [w.lower() for w in words]


def _name_keywords(name: str) -> list[str]:
    """SSRF-suggestive keywords found in a field/header name (order-stable)."""
    words = _name_words(name)
    hits: list[str] = []
    for word in words:
        if word in URL_NAME_KEYWORDS and word not in hits:
            hits.append(word)
    joined = "".join(words)
    for keyword in _SUBSTRING_KEYWORDS:
        if keyword in joined and keyword not in hits:
            hits.append(keyword)
    return hits


def _is_sensitive_name(name: str) -> bool:
    if str(name).strip().lower() in SENSITIVE_HEADERS:
        return True
    for word in _name_words(name):
        if word in _SENSITIVE_WORDS:
            return True
        if any(part in word for part in _SENSITIVE_PARTS):
            return True
    return False


def _looks_credential_value(value: str) -> bool:
    text = value.strip()
    if text.startswith("eyJ") and text.count(".") >= 2 and len(text) >= 20:
        return True
    if text.startswith(_SECRET_VALUE_PREFIXES):
        return True
    return text[:8].lower().startswith(("bearer ", "basic ", "digest "))


def _safe_name(name: Any) -> str:
    text = str(name)
    return redact(text) if _looks_credential_value(text) else clip(text, 60)


# --------------------------------------------------------- value classification

@dataclass(frozen=True)
class _Value:
    kind: str          # url | scheme-relative | host | ip | none
    scheme: str
    host: str
    host_class: str    # see _host_class
    ssrf_scheme: bool


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _host_class(host: str) -> str:
    """Classify a hostname / IP: internal family name, 'public' or ''."""
    if not host:
        return ""
    h = host.strip().strip("[]").rstrip(".").lower()
    if not h:
        return ""
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        ip = None
    if ip is not None:
        if ip in _META_IPS:
            return "cloud-metadata"
        if ip.is_loopback:
            return "loopback"
        if ip.is_link_local:
            return "link-local"
        if ip.is_private:
            return "private"
        if ip.version == _SHARED_NET.version and ip in _SHARED_NET:
            return "shared-address"
        if ip.is_unspecified:
            return "unspecified"
        if ip.is_reserved or ip.is_multicast:
            return "reserved"
        return "public"
    if h in _META_HOSTS:
        return "cloud-metadata"
    if h == "localhost" or h.endswith(".localhost"):
        return "loopback"
    if h.endswith(_INTERNAL_TLDS):
        return "internal-tld"
    return "public"


def _bare_host(value: str) -> str:
    """Host of a bare ``host`` / ``host:port`` / ``[ipv6]`` value, or ''."""
    v = value.strip()
    for sep in ("/", "?", "#", " ", "\t"):
        v = v.split(sep, 1)[0]
    if not v:
        return ""
    if v.startswith("["):
        end = v.find("]")
        return v[1:end].lower() if end > 1 else ""
    if "@" in v:
        v = v.rsplit("@", 1)[1]
    if v.count(":") == 1:
        head, _, port = v.partition(":")
        if port.isdigit():
            v = head
    h = v.rstrip(".").lower()
    if not h:
        return ""
    if _is_ip(h):
        return h
    if _BARE_HOST.fullmatch(h) and ("." in h or h == "localhost"
                                    or h.endswith(".localhost")):
        return h
    if _is_ip(v):
        return v.lower()
    return ""


def _classify_value(value: str) -> _Value:
    v = value.strip()
    if not v:
        return _Value("none", "", "", "", False)
    if _SCHEME_AUTHORITY.match(v) or v.startswith("//"):
        try:
            parts = urlsplit(v)
            host = (parts.hostname or "").rstrip(".")
            scheme = parts.scheme.lower()
        except ValueError:
            host, scheme = "", ""
        kind = "scheme-relative" if v.startswith("//") else "url"
        return _Value(kind, scheme, host, _host_class(host), scheme in _SSRF_SCHEMES)
    match = _SCHEME_ONLY.match(v)
    if match and "://" not in v:
        scheme = match.group(1).lower()
        return _Value("url", scheme, "", "", scheme in _SSRF_SCHEMES)
    host = _bare_host(v)
    if host:
        return _Value("ip" if _is_ip(host) else "host", "", host,
                      _host_class(host), False)
    return _Value("none", "", "", "", False)


# ----------------------------------------------------------- the one decision

@dataclass(frozen=True)
class _Decision:
    kind: str
    severity: str
    confidence: float
    value: _Value
    name_keywords: tuple


def _decide_field(name: str, value: str) -> _Decision | None:
    """Review decision for a body / query / path field (non-header)."""
    val = _classify_value(value)
    name_kw = tuple(_name_keywords(name))
    hc = val.host_class
    if hc == "cloud-metadata":
        return _Decision("cloud-metadata-host", "high", 0.8, val, name_kw)
    if hc in _INTERNAL_CLASSES:
        return _Decision("internal-host", "medium", 0.7, val, name_kw)
    if val.kind in ("url", "scheme-relative"):
        if val.ssrf_scheme and val.scheme not in ("http", "https"):
            return _Decision("non-http-scheme-url", "medium", 0.6, val, name_kw)
        if val.host:
            return _Decision("url-value", "low", 0.6, val, name_kw)
        if val.ssrf_scheme:
            return _Decision("non-http-scheme-url", "medium", 0.6, val, name_kw)
    if val.kind in ("host", "ip") and name_kw:
        return _Decision("host-value", "low", 0.5, val, name_kw)
    if name_kw:
        return _Decision("url-named-field", "info", 0.4, val, name_kw)
    return None


def _decide_header(name: str, value: str) -> _Decision | None:
    """Review decision for one of the SSRF-relevant request headers."""
    low = name.strip().lower()
    if low not in _HEADER_SCANNED:
        return None
    val = _classify_value(value)
    name_kw = tuple(_name_keywords(name))
    hc = val.host_class
    if hc == "cloud-metadata":
        return _Decision("cloud-metadata-host", "high", 0.8, val, name_kw)
    if hc in _INTERNAL_CLASSES:
        return _Decision("internal-host", "medium", 0.7, val, name_kw)
    if val.kind in ("url", "scheme-relative") and val.ssrf_scheme \
            and val.scheme not in ("http", "https"):
        return _Decision("non-http-scheme-url", "medium", 0.6, val, name_kw)
    if low in _HEADER_OVERRIDE and val.host:
        kind = "url-value" if val.kind in ("url", "scheme-relative") else "host-value"
        return _Decision(kind, "low", 0.5, val, name_kw)
    return None


# -------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedRequest:
    """One captured request reduced to what the SSRF-surface map reads.

    ``url`` may be an absolute URL or just a path with a query string. ``body``
    may be a string, bytes or already-parsed JSON (mapping / list). ``headers``
    may be a mapping, an iterable of ``(name, value)`` pairs or a pasted header
    block. Nothing here is sent anywhere.
    """

    url: str | None = None
    method: str = "GET"
    headers: Any = None
    body: Any = None
    content_type: str | None = None


@dataclass(frozen=True)
class _Field:
    index: int
    method: str
    target: str
    source: str        # query | path | path-param | form | json | header
    name: str
    value: str
    is_header: bool = False


# --------------------------------------------------------------- collection

def _as_text(value: Any, limit: int) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value[:limit]).decode("utf-8", "replace")
    return str(value)[:limit]


def _header_pairs(headers: Any) -> list[tuple[str, str]]:
    """Normalise a header mapping / pair list / pasted block; bounded."""
    pairs: list[tuple[str, str]] = []

    def push(name: Any, value: Any) -> bool:
        if len(pairs) >= MAX_HEADERS:
            return False
        if isinstance(value, (list, tuple)):
            for item in value:
                if not push(name, item):
                    return False
            return True
        key = _as_text(name, MAX_HEADER_NAME_CHARS).strip()
        if not key or " " in key:
            return True
        pairs.append((key, _as_text(value, MAX_HEADER_VALUE_CHARS).strip()))
        return True

    if headers is None:
        return pairs
    if isinstance(headers, (str, bytes, bytearray)):
        block = _as_text(headers, MAX_HEADERS * (MAX_HEADER_VALUE_CHARS + 300))
        for line in block.split("\n", MAX_HEADERS * 2)[:MAX_HEADERS * 2]:
            nm, sep, val = line.partition(":")
            if not sep or not nm.strip() or " " in nm.strip():
                continue
            if not push(nm, val.strip()):
                break
        return pairs
    if isinstance(headers, Mapping):
        for name, value in headers.items():
            if not push(name, value):
                break
        return pairs
    if isinstance(headers, (list, tuple)):
        for item in headers:
            if isinstance(item, Mapping) and "name" in item and "value" in item:
                ok = push(item["name"], item["value"])
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                ok = push(item[0], item[1])
            else:
                continue
            if not ok:
                break
        return pairs
    return pairs


def _target(url: Any, method: str) -> str:
    if url is None:
        return "(no url)"
    text = _as_text(url, MAX_URL_CHARS).strip()
    if not text:
        return "(no url)"
    try:
        parts = urlsplit(text)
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
    path = text.split("?", 1)[0].split("#", 1)[0]
    return clip(path or "/", 200) or "/"


def _add_pairs(out: list[tuple[str, str]], source: str, encoded: str) -> None:
    for part in encoded.split("&", MAX_PAIRS)[:MAX_PAIRS]:
        if not part:
            continue
        key, sep, value = part.partition("=")
        if sep:
            out.append((unquote_plus(key), unquote_plus(value)))
        else:
            out.append((f"{source}[bare]", unquote_plus(part)))


def _flatten_json(doc: Any) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    stack: list[tuple[str, Any, int]] = [("", doc, 0)]
    visited = 0
    while stack and visited < MAX_JSON_NODES:
        path, node, depth = stack.pop()
        visited += 1
        if isinstance(node, str):
            out.append((path or "$", node))
        elif isinstance(node, Mapping):
            if depth >= MAX_JSON_DEPTH:
                continue
            for key in reversed(list(node)[:MAX_JSON_NODES]):
                label = str(key)[:64]
                stack.append((f"{path}.{label}" if path else label,
                              node[key], depth + 1))
        elif isinstance(node, (list, tuple)):
            if depth >= MAX_JSON_DEPTH:
                continue
            for idx in range(min(len(node), MAX_JSON_NODES) - 1, -1, -1):
                stack.append((f"{path}[{idx}]", node[idx], depth + 1))
    return out


def _collect_fields(index: int, req: CapturedRequest) -> list[_Field]:
    method = clip(str(req.method or "GET"), 16).upper() or "GET"
    target = _target(req.url, method)
    pairs = _header_pairs(req.headers)
    ctype = req.content_type
    if ctype is None:
        ctype = next((v for k, v in pairs if k.lower() == "content-type"), "")
    ctype = _as_text(ctype, 256).lower()

    raw: list[tuple[str, str, str]] = []   # (source, name, value)

    # --- URL: path segments, matrix params, query ---
    if req.url is not None:
        text = _as_text(req.url, MAX_URL_CHARS).strip()
        try:
            parts = urlsplit(text)
            path, query = parts.path, parts.query
        except ValueError:
            path, query = "", text.partition("#")[0].partition("?")[2]
        segments = [s for s in path.split("/", MAX_PATH_SEGMENTS + 1) if s]
        for i, segment in enumerate(segments[:MAX_PATH_SEGMENTS]):
            head, sep, matrix = segment.partition(";")
            if head:
                raw.append(("path", f"path[{i}]", unquote(head)))
            if sep:
                for param in matrix.split(";", 8)[:8]:
                    key, eq, value = param.partition("=")
                    if eq:
                        raw.append(("path-param", unquote(key), unquote(value)))
        if query:
            pool: list[tuple[str, str]] = []
            _add_pairs(pool, "query", query)
            raw.extend(("query", k, v) for k, v in pool)

    # --- body: form or JSON ---
    body = req.body
    if body is not None:
        if isinstance(body, (Mapping, list, tuple)):
            raw.extend(("json", k, v) for k, v in _flatten_json(body))
        else:
            text = _as_text(body, MAX_BODY_CHARS).strip()
            if text:
                looks_json = text[:1] in "{["
                if "multipart/" in ctype:
                    pass
                elif "x-www-form-urlencoded" in ctype or (
                        "json" not in ctype and not looks_json and "=" in text
                        and "\n" not in text and "<" not in text[:200]):
                    pool = []
                    _add_pairs(pool, "form", text)
                    raw.extend(("form", k, v) for k, v in pool)
                elif "json" in ctype or looks_json:
                    try:
                        doc = json.loads(text)
                    except (ValueError, RecursionError):
                        doc = None
                    if doc is not None:
                        raw.extend(("json", k, v) for k, v in _flatten_json(doc))

    fields: list[_Field] = []
    for source, name, value in raw:
        if len(fields) >= MAX_FIELDS:
            break
        name = str(name)[:256]
        value = _as_text(value, MAX_VALUE_CHARS)
        if _is_sensitive_name(name) or _looks_credential_value(value):
            continue
        fields.append(_Field(index, method, target, source, name, value, False))

    # --- headers (curated SSRF-relevant set only) ---
    for name, value in pairs:
        if len(fields) >= MAX_FIELDS:
            break
        if name.lower() not in _HEADER_SCANNED:
            continue
        fields.append(_Field(index, method, target, "header", name,
                             _as_text(value, MAX_VALUE_CHARS), True))
    return fields


# ------------------------------------------------------------------ evidence

def _mask_userinfo(text: str) -> str:
    head, sep, rest = text.partition("://")
    if not sep:
        return text
    end = len(rest)
    for mark in "/?#":
        pos = rest.find(mark)
        if pos != -1:
            end = min(end, pos)
    authority = rest[:end]
    if "@" not in authority:
        return text
    userinfo, _, hostpart = authority.rpartition("@")
    return f"{head}://{redact(userinfo, 0)}@{hostpart}{rest[end:]}"


def _redact_value(value: str) -> str:
    v = value.strip()
    if _looks_credential_value(v):
        return redact(v, 0)
    v = _mask_userinfo(v)
    v = _SECRET_QUERY_KEY.sub(
        lambda m: m.group(0).split("=", 1)[0] + "=" + redact(m.group(0).split("=", 1)[1], 0),
        v,
    )
    return v


def _evidence(fld: _Field) -> str:
    return clip(f"{fld.source} {_safe_name(fld.name)} = {_redact_value(fld.value)}",
                EVIDENCE_CHARS)


# ------------------------------------------------------------------- signals

_HOST_CLASS_WORDS = {
    "cloud-metadata": "a cloud instance-metadata endpoint",
    "loopback": "a loopback address",
    "link-local": "a link-local address",
    "private": "a private (RFC 1918) address",
    "shared-address": "a shared carrier-grade NAT address",
    "unspecified": "the unspecified address",
    "reserved": "a reserved or multicast address",
    "internal-tld": "an internal-only host name",
}

_NOT_ESTABLISHED = (
    "Whether the server actually performs a request using this value, and "
    "whether such a request would reach anything sensitive; this signal is a "
    "review priority only."
)
_NEXT_REPLAY = (
    "Replay this captured request by hand, changing only this field, and watch "
    "whether the server makes an outbound connection (for example with an "
    "out-of-band listener you control)."
)
_NEXT_CONFIRM = (
    "Confirm by hand whether the field is used to build a server-side request; "
    "the value shown is your own captured input, not a verdict."
)


def _describe(fld: _Field, dec: _Decision) -> tuple[list[str], list[str]]:
    val = dec.value
    observed: list[str] = []
    where = f"{fld.source.capitalize()} field '{_safe_name(fld.name)}'" \
        if not fld.is_header else f"Request header '{_safe_name(fld.name)}'"
    if dec.name_keywords:
        observed.append(
            f"{where} has a name that suggests a request target "
            f"(matched: {', '.join(dec.name_keywords)}).")
    if val.kind in ("url", "scheme-relative"):
        observed.append(
            f"Its captured value is a {val.kind.replace('-', ' ')} value"
            + (f" using the '{clip(val.scheme, 24)}' scheme" if val.scheme else "")
            + ".")
    elif val.kind in ("host", "ip"):
        observed.append(f"Its captured value looks like a bare "
                        f"{'IP address' if val.kind == 'ip' else 'hostname'}.")
    elif not dec.name_keywords:
        observed.append("Its captured value is flagged for an SSRF review.")
    if val.host_class in _HOST_CLASS_WORDS:
        observed.append("The host in the captured value resolves, by name "
                        f"shape, to {_HOST_CLASS_WORDS[val.host_class]}.")
    inferred = [
        "If the server fetches this value, an SSRF reviewer can try pointing it "
        "at an internal resource; this is a place to look, not an established "
        "finding."
    ]
    if val.host_class == "cloud-metadata":
        inferred.append("A value already aimed at an instance-metadata host is "
                        "a high-priority place to review first.")
    return observed, inferred


def _make_signal(fld: _Field, dec: _Decision) -> Signal:
    val = dec.value
    observed, inferred = _describe(fld, dec)
    location = clip(f"{fld.method} {fld.target} [{fld.source}:{_safe_name(fld.name)}]", 300)
    title = clip(
        f"SSRF review candidate: {fld.source} input "
        f"'{_safe_name(fld.name)}' "
        + {
            "cloud-metadata-host": "targets a cloud metadata host",
            "internal-host": "targets an internal-looking host",
            "non-http-scheme-url": "uses a non-http URL scheme",
            "url-value": "carries a URL",
            "host-value": "carries a hostname or IP",
            "url-named-field": "is named like a request target",
        }[dec.kind],
        200)
    detail = {
        "source": fld.source,
        "field": _safe_name(fld.name),
        "method": fld.method,
        "target": fld.target,
        "value_kind": val.kind,
        "scheme": clip(val.scheme, 24),
        "host": clip(val.host, 120),
        "host_class": val.host_class or "unknown",
        "name_keywords": list(dec.name_keywords),
        "observed": observed,
        "inferred": inferred,
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_REPLAY, _NEXT_CONFIRM],
    }
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.{dec.kind}",
        title=title,
        severity=dec.severity,
        confidence=dec.confidence,
        evidence=_evidence(fld),
        location=location,
        detail=detail,
    )


def analyze_ssrf_surface(
    requests: "CapturedRequest | Iterable[CapturedRequest] | None",
) -> list[Signal]:
    """Map the SSRF review surface of captured requests. Sends nothing.

    Accepts one :class:`CapturedRequest` or an iterable of them. Returns a
    deterministic, review-priority-sorted list of :class:`Signal`, one per
    URL-bearing input worth a server-side-request-forgery review. Evidence is
    redacted and no payload or internal URL to try is ever produced.

    Raises ``TypeError`` when an item is not a ``CapturedRequest``; hostile
    *content* (oversized, malformed or binary values) never raises.
    """
    if requests is None:
        return []
    if isinstance(requests, CapturedRequest):
        requests = [requests]
    elif isinstance(requests, (str, bytes, bytearray, Mapping)):
        raise TypeError("analyze_ssrf_surface expects CapturedRequest instances")
    try:
        iterator = iter(requests)
    except TypeError:
        raise TypeError("analyze_ssrf_surface expects CapturedRequest instances") from None

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped = 0
    capped = False
    for index, req in enumerate(iterator):
        if not isinstance(req, CapturedRequest):
            raise TypeError("analyze_ssrf_surface expects CapturedRequest instances")
        if index >= MAX_REQUESTS:
            dropped += 1
            continue
        for fld in _collect_fields(index, req):
            dec = _decide_header(fld.name, fld.value) if fld.is_header \
                else _decide_field(fld.name, fld.value)
            if dec is None:
                continue
            key = (dec.kind, fld.source, _safe_name(fld.name), dec.value.scheme,
                   dec.value.host, dec.value.host_class, dec.value.kind, fld.target)
            if key in seen:
                continue
            seen.add(key)
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
            signals.append(_make_signal(fld, dec))
        if len(signals) >= MAX_SIGNALS:
            capped = True
            break
    if dropped or capped:
        reasons = []
        if dropped:
            reasons.append(f"{dropped} request(s) beyond the first {MAX_REQUESTS} were ignored")
        if capped:
            reasons.append(f"the signal cap of {MAX_SIGNALS} was reached")
        signals.append(Signal(
            analyzer=ANALYZER, kind=f"{ANALYZER}.input-truncated",
            title="SSRF surface map is incomplete: a cap was reached",
            severity="info", confidence=1.0, evidence="; ".join(reasons),
            location="input",
            detail={"dropped_requests": dropped, "signal_cap_reached": capped}))
    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
