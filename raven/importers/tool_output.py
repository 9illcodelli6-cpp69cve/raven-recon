"""Offline importer for the output files of common open-source recon tools.

A researcher who has already run a tool within a program's rules can hand its
saved output to RAVEN. Each parser here turns that text into one normalised
:class:`ToolImport`: hosts, URLs and (for nuclei) candidate findings, filtered by
a :class:`raven.scope.Scope` when one is supplied.

What it does:

* ``parse_subfinder``, ``parse_amass``, ``parse_assetfinder`` / ``parse_host_list``,
  ``parse_dnsx``, ``parse_httpx``, ``parse_nuclei``, ``parse_ffuf``,
  ``parse_gau_waybackurls``, ``parse_katana``, ``parse_naabu`` and
  ``parse_nmap_xml`` each read one tool's formats (plain text and JSON lines where
  the tool has both).
* ``detect_tool`` guesses the format from a bounded sample and
  ``import_tool_output`` dispatches to the matching parser.
* ``to_import_items`` flattens a result into plain host / URL strings for RAVEN's
  existing import path.

Limits, by design:

* **This module never runs a tool** and never touches the network, DNS, the
  filesystem or the environment. It only transforms text passed to it.
* The text is untrusted: tool output repeats whatever the scanned hosts answered.
  Total size, line count, line length, item counts and XML depth are capped.
  Blank lines, partial lines, ANSI colour codes and log noise are tolerated and
  reported as skipped, never raised.
* Every host goes through :func:`raven.scope.hostname` and every URL through
  :func:`raven.scope.canonical_url`. Invalid entries are skipped with a reason.
  With a scope, entries outside it are skipped and counted, never imported.
* Only names the researcher asked about become hosts. Resolved addresses, CNAME
  targets and reverse-DNS names are attached to a host as data; they are not
  imported as hosts of their own.
* nuclei results are imported as *candidates* (``status`` is always
  ``"candidate-imported"``). ``severity`` is a review priority taken from the
  template, not a verdict; a human verifies the behaviour first. Raw requests,
  responses and ``curl-command`` are dropped, and titles, descriptions, banners
  and extracted values are redacted and clipped.
* ``urls`` keep the exact canonical URL so it can be re-imported;
  ``ToolImport.to_dict()`` redacts credential-looking query values by default.
* The plain-text httpx format does not label its bracketed columns, so only the
  status, content length, content type and (first remaining column) title are
  recognised; the rest is kept as unlabelled ``extra["fields"]``.
* nmap XML is parsed with entity and DTD processing refused. A document carrying
  an ``ENTITY`` declaration or any ``DOCTYPE`` other than the bare
  ``<!DOCTYPE nmaprun>`` line that nmap itself writes is rejected with
  :class:`ImportError_`.
"""
from __future__ import annotations

import csv
import ipaddress
import json
import re
import xml.parsers.expat as _expat
from dataclasses import dataclass, field
from typing import Any, Iterator, Optional
from urllib.parse import unquote, urlsplit

from ..analyzers.base import bound, clip, redact
from ..scope import canonical_url, hostname
from .base import ImportError_, MAX_IMPORT_BYTES, MAX_ITEMS, in_scope

__all__ = [
    "TOOLS",
    "STATUS_CANDIDATE",
    "MAX_TOOL_CHARS",
    "MAX_LINES",
    "ToolImport",
    "parse_subfinder",
    "parse_amass",
    "parse_assetfinder",
    "parse_host_list",
    "parse_dnsx",
    "parse_httpx",
    "parse_nuclei",
    "parse_ffuf",
    "parse_gau_waybackurls",
    "parse_katana",
    "parse_naabu",
    "parse_nmap_xml",
    "detect_tool",
    "import_tool_output",
    "to_import_items",
]

TOOLS = (
    "subfinder", "amass", "assetfinder", "hostlist", "dnsx", "httpx", "nuclei",
    "ffuf", "gau", "waybackurls", "urls", "katana", "naabu", "nmap",
)
STATUS_CANDIDATE = "candidate-imported"
SEVERITIES = ("info", "low", "medium", "high")

MAX_TOOL_CHARS = min(32 * 1024 * 1024, MAX_IMPORT_BYTES)
MAX_LINES = 500_000
MAX_PLAIN_LINE_CHARS = 16_384
MAX_JSON_LINE_CHARS = 2_000_000
MAX_FINDINGS = 10_000
MAX_SKIPPED_RECORDED = 2_000
MAX_WARNINGS = 200
MAX_LIST_ITEMS = 50
MAX_PORTS_PER_HOST = 2_000
MAX_EXTRACTED = 20
MAX_TEXT_FIELD = 300
MAX_DESCRIPTION = 1_000
MAX_SCRUB_CHARS = 8_192
MAX_XML_DEPTH = 64
MAX_XML_ELEMENTS = 2_000_000
DETECT_SAMPLE_CHARS = 262_144
DETECT_SAMPLE_LINES = 40

_REASON_SCOPE = "out of scope"
_REASON_LIMIT = "item limit reached"

STATIC_EXTENSIONS = frozenset({
    "png", "jpg", "jpeg", "gif", "bmp", "ico", "svg", "webp", "avif", "tif", "tiff",
    "css", "woff", "woff2", "ttf", "eot", "otf",
    "mp3", "mp4", "m4a", "m4v", "avi", "mov", "webm", "ogg", "wav", "flv",
})

_ALIASES = {
    "hosts": "hostlist", "host-list": "hostlist", "host_list": "hostlist",
    "wayback": "waybackurls", "url-list": "urls", "url_list": "urls",
    "nmap-xml": "nmap", "nmap_xml": "nmap",
}

# --------------------------------------------------------------------------- #
# Text hygiene: bounding, ANSI removal, redaction
# --------------------------------------------------------------------------- #
_ANSI = re.compile(r"\x1b\[[0-9;:?]{0,32}[ -/]{0,2}[@-~]")
# Drop the remaining C0 controls (a stray ESC, NUL, backspace, CR ...); keep tab and newline.
_CONTROL = {c: None for c in range(32) if c not in (9, 10)}
_CONTROL[127] = None

_HEADER_SECRET = re.compile(
    r"(?i)\b((?:proxy-)?authorization|set-cookie|cookie|x-api-key|x-auth-token|x-csrf-token)"
    r"(\s{0,3}:\s{0,3})[^\r\n]{1,4000}"
)
_SCHEME_SECRET = re.compile(r"(?i)\b(bearer|basic)(\s{1,3})([A-Za-z0-9._~+/=-]{16,2000})")
_KV_SECRET = re.compile(
    r"(?i)(?<![A-Za-z0-9])("
    r"[\w.-]{0,40}(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key"
    r"|session[_-]?id|credential|signature)[\w.-]{0,20}"
    r"|pass|pwd|auth|jwt|sig|sid)"
    r"(\s{0,3}[=:]\s{0,3})([\"']?)([^\s\"'&;,<>]{1,512})"
)
# Vendor token shapes. The prefixes are split so the source never contains a
# contiguous credential-looking literal.
_TOKEN_SHAPES = re.compile(
    "|".join((
        r"\b(?:" + "AK" + "IA|AS" + "IA)[0-9A-Z]{16}\\b",
        r"\b" + "gh" + r"[pousr]_[A-Za-z0-9]{20,255}",
        r"\b" + "xo" + r"x[abprs]-[A-Za-z0-9-]{10,200}",
        r"\b" + "AI" + r"za[0-9A-Za-z_-]{35}",
        r"\b[sr]k_(?:" + "live" + "|test)_[0-9A-Za-z]{16,200}",
        r"\beyJ[A-Za-z0-9_-]{8,2000}\.[A-Za-z0-9_-]{8,2000}\.[A-Za-z0-9_-]{0,2000}",
    ))
)
_PRIVATE_KEY = re.compile(
    "-----BEGIN" + r" [A-Z ]{0,40}PRIVATE" + r" KEY-----[^-]{0,8000}"
    r"(?:-----END [A-Z ]{0,40}KEY-----)?"
)
_LONG_TOKEN = re.compile(r"[A-Za-z0-9+/_=-]{32,4000}")
_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{0,15}://)[^\s/@?#]{1,512}@")

_SENSITIVE_PARAM_EXACT = frozenset({
    "key", "code", "sig", "sid", "auth", "otp", "pwd", "pass", "jwt", "pin", "s3key",
})
_SENSITIVE_PARAM_PARTS = (
    "password", "passwd", "secret", "token", "apikey", "api_key", "api-key",
    "access_key", "accesskey", "private_key", "session", "cookie", "credential",
    "signature", "authorization",
)
_SECRET_TEMPLATE_WORDS = (
    "token", "secret", "apikey", "api-key", "credential", "creds", "password",
    "private-key", "default-login", "keys",
)


def _scrub(value: Any) -> str:
    """Redact credential-looking substrings of free text (bounded, not clipped)."""
    text = bound(value, MAX_SCRUB_CHARS)
    text = _PRIVATE_KEY.sub("[redacted private key]", text)
    text = _USERINFO.sub(lambda m: f"{m.group(1)}[redacted]@", text)
    text = _HEADER_SECRET.sub(lambda m: f"{m.group(1)}{m.group(2)}[redacted]", text)
    text = _SCHEME_SECRET.sub(lambda m: f"{m.group(1)}{m.group(2)}{redact(m.group(3))}", text)
    text = _KV_SECRET.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}{redact(m.group(4))}", text)
    return _TOKEN_SHAPES.sub(lambda m: redact(m.group(0)), text)


def _text(value: Any, limit: int = MAX_TEXT_FIELD) -> str:
    """A display-safe field: strings (or numbers) only, redacted, single line, clipped."""
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return ""
    return clip(_scrub(value), limit)


def _sensitive_param(name: str) -> bool:
    name = unquote(name[:200]).lower()
    return name in _SENSITIVE_PARAM_EXACT or any(p in name for p in _SENSITIVE_PARAM_PARTS)


def _redact_url(url: Any) -> str:
    """Mask credential-looking query values and token shapes of a URL, for display."""
    text = _USERINFO.sub(lambda m: f"{m.group(1)}[redacted]@", bound(url, MAX_SCRUB_CHARS * 4))
    head, sep, query = text.partition("?")
    if sep:
        pairs = []
        for pair in query.split("&"):
            name, eq, value = pair.partition("=")
            if eq and value and _sensitive_param(name):
                value = redact(value)
            pairs.append(name + eq + value)
        text = head + sep + "&".join(pairs)
    return _TOKEN_SHAPES.sub(lambda m: redact(m.group(0)), text)


def _display(value: Any, limit: int = MAX_TEXT_FIELD) -> str:
    """Text that may be a URL or free text (skip records, matched-at, redirects)."""
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return ""
    text = bound(value, MAX_SCRUB_CHARS)
    return clip(_scrub(_redact_url(text)), limit)


def _prepare(text: Any, limit: int = MAX_TOOL_CHARS) -> tuple[str, bool]:
    """Bound the input and remove ANSI colour codes, control characters and a BOM."""
    if text is None:
        return "", False
    if not isinstance(text, (str, bytes, bytearray)):
        text = str(text)
    truncated = len(text) > limit
    out = bound(text, limit)
    if "\x1b" in out:
        out = _ANSI.sub("", out)
    out = out.translate(_CONTROL)
    return out.lstrip("﻿"), truncated


# --------------------------------------------------------------------------- #
# Small typed accessors over hostile JSON values
# --------------------------------------------------------------------------- #
def _str(value: Any, limit: int = 4_096) -> str:
    return value[:limit] if isinstance(value, str) else ""


def _int(value: Any, low: int = 0, high: int = 10**12) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            return None
        value = int(value)
    elif isinstance(value, str):
        value = value.strip()
        if not (0 < len(value) <= 13 and value.isascii() and value.isdigit()):
            return None
        value = int(value)
    if not isinstance(value, int):
        return None
    return value if low <= value <= high else None


def _status(value: Any) -> Optional[int]:
    return _int(value, 100, 599)


def _port(value: Any) -> Optional[int]:
    return _int(value, 1, 65535)


def _list(value: Any, max_items: int = MAX_LIST_ITEMS) -> list:
    """A list of strings from a JSON list, or from one comma-separated string."""
    if isinstance(value, str):
        value = value[:8_192].split(",")
    if not isinstance(value, list):
        return []
    return [v for v in value[: max_items * 4] if isinstance(v, str) and v.strip()][:max_items]


def _texts(value: Any, limit: int = 100, max_items: int = MAX_LIST_ITEMS) -> list:
    out: list = []
    for item in _list(value, max_items):
        item = _text(item.strip(), limit)
        if item and item not in out:
            out.append(item)
    return out


def _ips(values: Any) -> list:
    out: list = []
    for item in _list(values):
        try:
            ip = ipaddress.ip_address(item.strip().strip("[]")[:64]).compressed
        except ValueError:
            continue
        if ip not in out:
            out.append(ip)
    return out


def _names(values: Any) -> list:
    out: list = []
    for item in _list(values):
        try:
            name = hostname(item[:300])
        except (ValueError, UnicodeError):
            continue
        if name not in out:
            out.append(name)
    return out


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _split_host_port(token: str) -> tuple[str, Optional[str]]:
    """``host``, ``host:port`` or ``[v6]:port`` -> (host, port text or None)."""
    token = token.strip()
    if token.startswith("["):
        end = token.find("]")
        if end > 0:
            rest = token[end + 1:]
            return token[1:end], (rest[1:] if rest.startswith(":") else None)
        return token, None
    if token.count(":") == 1:
        host, _, port = token.partition(":")
        return host, port
    return token, None


def _url_host(url: str) -> str:
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""


def _host_of(value: Any) -> str:
    """Validated hostname of a URL, ``host:port`` or bare host; ``""`` when none."""
    token = _str(value, 8_300).strip()
    if not token:
        return ""
    try:
        if "://" in token:
            return _url_host(canonical_url(token))
        return hostname(_split_host_port(token)[0])
    except (ValueError, UnicodeError):
        return ""


# --------------------------------------------------------------------------- #
# Result type
# --------------------------------------------------------------------------- #
@dataclass
class ToolImport:
    """Normalised content of one tool output file, with what was skipped and why.

    ``hosts``:    ``{host, source, ips, cnames, extra}``
    ``urls``:     ``{url, status, title, tech, content_length, content_type, source, extra}``
    ``findings``: candidates, see :func:`parse_nuclei`
    ``skipped``:  at most ``MAX_SKIPPED_RECORDED`` ``{item, reason}`` records;
                  ``skip_counts`` holds the complete per-reason totals.
    """

    tool: str
    hosts: list = field(default_factory=list)
    urls: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    skipped: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    skip_counts: dict = field(default_factory=dict)
    meta: dict = field(default_factory=dict)

    def skip(self, item: Any, reason: str) -> None:
        self.skip_counts[reason] = self.skip_counts.get(reason, 0) + 1
        if len(self.skipped) < MAX_SKIPPED_RECORDED:
            self.skipped.append({"item": _display(str(item)[:2_000]), "reason": reason})

    def warn(self, message: str) -> None:
        if message not in self.warnings and len(self.warnings) < MAX_WARNINGS:
            self.warnings.append(message)

    @property
    def skipped_total(self) -> int:
        return sum(self.skip_counts.values())

    @property
    def out_of_scope(self) -> int:
        return self.skip_counts.get(_REASON_SCOPE, 0)

    def summary(self) -> dict:
        return {
            "tool": self.tool,
            "hosts": len(self.hosts),
            "urls": len(self.urls),
            "findings": len(self.findings),
            "skipped": self.skipped_total,
            "out_of_scope": self.out_of_scope,
            "warnings": len(self.warnings),
        }

    def to_dict(self, redact: bool = True) -> dict:
        """Serialisable copy. With ``redact`` (default) URL query secrets are masked."""
        urls = []
        for entry in self.urls:
            item = _copy(entry)
            if redact:
                item["url"] = _redact_url(item["url"])
            urls.append(item)
        return {
            "tool": self.tool,
            "hosts": [_copy(h) for h in self.hosts],
            "urls": urls,
            "findings": [_copy(f) for f in self.findings],
            "skipped": [dict(s) for s in self.skipped],
            "skip_counts": {k: self.skip_counts[k] for k in sorted(self.skip_counts)},
            "warnings": list(self.warnings),
            "meta": _copy(self.meta),
            "summary": self.summary(),
        }


def _copy(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _copy(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_copy(v) for v in value]
    return value


class _Builder:
    """Validates, scope-filters, de-duplicates and collects entries for one parse."""

    def __init__(self, tool: str, scope: Any, text: Any, limit: int = MAX_TOOL_CHARS):
        self.result = ToolImport(tool=tool)
        self.scope = scope
        self.text, truncated = _prepare(text, limit)
        if truncated and tool != "nmap":
            # The cut almost certainly fell inside a line; a clipped name can still be
            # a valid (but different) host, so the partial last line is not parsed.
            self.text = self.text[: self.text.rfind("\n") + 1]
        self._hosts: dict = {}
        self._urls: dict = {}
        self._findings: set = set()
        self.lines_read = 0
        if truncated:
            self.result.warn(f"input truncated to {limit} characters")

    # -- lines ------------------------------------------------------------- #
    def lines(self, max_chars: int = MAX_PLAIN_LINE_CHARS) -> Iterator[str]:
        """Non-empty, stripped lines; over-long lines are skipped, not scanned."""
        start, text, size = 0, self.text, len(self.text)
        while start < size:
            if self.lines_read >= MAX_LINES:
                self.result.warn(f"stopped after {MAX_LINES} lines")
                return
            end = text.find("\n", start)
            if end < 0:
                end = size
            self.lines_read += 1
            if end - start > max_chars:
                self.result.skip(text[start:start + 120], "line too long")
            else:
                line = text[start:end].strip()
                if line:
                    yield line
            start = end + 1

    def records(self) -> Iterator[tuple]:
        """``("json", dict)`` for JSON object lines, ``("text", str)`` for the rest.

        A file holding one JSON array of objects is accepted as well.
        """
        head = self.text.lstrip()
        if head.startswith("[") and head[1:].lstrip().startswith("{"):
            doc = _loads(head)
            if isinstance(doc, list):
                if len(doc) > MAX_LINES:
                    self.result.warn(f"stopped after {MAX_LINES} records")
                for item in doc[:MAX_LINES]:
                    if isinstance(item, dict):
                        yield "json", item
                    else:
                        self.result.skip(str(item)[:120], "not a JSON object")
                return
        for line in self.lines(MAX_JSON_LINE_CHARS):
            if line.startswith("{"):
                obj = _loads(line)
                if isinstance(obj, dict):
                    yield "json", obj
                else:
                    self.result.skip(line[:120], "malformed JSON line")
            elif len(line) > MAX_PLAIN_LINE_CHARS:
                self.result.skip(line[:120], "line too long")
            elif not line.startswith("#"):
                yield "text", line

    # -- entries ------------------------------------------------------------ #
    def host_allowed(self, host: str) -> bool:
        if self.scope is None:
            return True
        try:
            return bool(self.scope.allows_host(host))
        except Exception:
            return False

    def host(self, raw: Any, source: str = "", ips: Any = (), cnames: Any = (),
             extra: Optional[dict] = None, dotted: bool = False) -> str:
        """Add one host; returns the normalised name, or ``""`` when it was skipped.

        ``dotted`` refuses single-label names, which in free text are almost always
        log words rather than hosts.
        """
        token = _str(raw, 600).strip()
        if token.startswith("*."):
            token = token[2:]
        if not token:
            return ""
        try:
            name = hostname(token)
        except (ValueError, UnicodeError):
            self.result.skip(token, "invalid host")
            return ""
        if dotted and "." not in name and not _is_ip(name):
            self.result.skip(token, "not a hostname")
            return ""
        if not self.host_allowed(name):
            self.result.skip(name, _REASON_SCOPE)
            return ""
        entry = self._hosts.get(name)
        if entry is None:
            if len(self._hosts) >= MAX_ITEMS:
                self.result.skip(name, _REASON_LIMIT)
                self.result.warn(f"stopped collecting hosts after {MAX_ITEMS}")
                return ""
            entry = {"host": name, "source": source or self.result.tool,
                     "ips": [], "cnames": [], "extra": {}}
            self._hosts[name] = entry
            self.result.hosts.append(entry)
        for ip in ips or ():
            if ip not in entry["ips"] and len(entry["ips"]) < MAX_LIST_ITEMS:
                entry["ips"].append(ip)
        for cname in cnames or ():
            if cname != name and cname not in entry["cnames"] and len(entry["cnames"]) < MAX_LIST_ITEMS:
                entry["cnames"].append(cname)
        _merge(entry["extra"], extra)
        return name

    def url(self, raw: Any, source: str = "", status: Optional[int] = None, title: str = "",
            tech: Any = (), content_length: Optional[int] = None, content_type: str = "",
            extra: Optional[dict] = None) -> str:
        """Add one URL; returns the canonical form, or ``""`` when it was skipped."""
        token = _str(raw, 8_300).strip()
        if not token:
            return ""
        try:
            url = canonical_url(token)
        except (ValueError, UnicodeError):
            self.result.skip(token, "invalid url")
            return ""
        if not in_scope(url, self.scope):
            self.result.skip(url, _REASON_SCOPE)
            return ""
        entry = self._urls.get(url)
        if entry is None:
            if len(self._urls) >= MAX_ITEMS:
                self.result.skip(url, _REASON_LIMIT)
                self.result.warn(f"stopped collecting URLs after {MAX_ITEMS}")
                return ""
            entry = {"url": url, "status": None, "title": "", "tech": [],
                     "content_length": None, "content_type": "",
                     "source": source or self.result.tool, "extra": {}}
            self._urls[url] = entry
            self.result.urls.append(entry)
        if entry["status"] is None:
            entry["status"] = status
        if entry["content_length"] is None:
            entry["content_length"] = content_length
        entry["title"] = entry["title"] or title
        entry["content_type"] = entry["content_type"] or content_type
        for item in tech or ():
            if item not in entry["tech"] and len(entry["tech"]) < MAX_LIST_ITEMS:
                entry["tech"].append(item)
        _merge(entry["extra"], extra)
        return url

    def finding(self, item: dict) -> None:
        key = (item["template_id"], item["extra"].get("matcher_name", ""),
               item["matched_at"], item["host"])
        if key in self._findings:
            return
        if len(self.result.findings) >= MAX_FINDINGS:
            self.result.skip(item["template_id"], _REASON_LIMIT)
            self.result.warn(f"stopped collecting findings after {MAX_FINDINGS}")
            return
        self._findings.add(key)
        self.result.findings.append(item)

    def done(self) -> ToolImport:
        for entry in self.result.hosts:
            entry["ips"].sort()
            entry["cnames"].sort()
            ports = entry["extra"].get("ports")
            if isinstance(ports, list):
                ports.sort(key=lambda p: (p.get("port", 0), p.get("protocol", "")))
        for entry in self.result.urls:
            entry["tech"].sort()
        self.result.meta["lines"] = self.lines_read
        if not (self.result.hosts or self.result.urls or self.result.findings):
            self.result.warn("no entries imported")
        return self.result


def _merge(target: dict, extra: Optional[dict]) -> None:
    """Fold ``extra`` into ``target``: first scalar wins, lists are unioned."""
    for key, value in (extra or {}).items():
        if value in (None, "", [], {}):
            continue
        if isinstance(value, list):
            current = target.setdefault(key, [])
            if not isinstance(current, list):
                continue
            limit = MAX_PORTS_PER_HOST if key == "ports" else MAX_LIST_ITEMS
            if key == "ports":
                seen = {(p.get("port"), p.get("protocol")) for p in current}
                for port in value:
                    ident = (port.get("port"), port.get("protocol"))
                    if ident not in seen and len(current) < limit:
                        seen.add(ident)
                        current.append(port)
            else:
                for item in value:
                    if item not in current and len(current) < limit:
                        current.append(item)
        else:
            target.setdefault(key, value)


def _loads(text: str) -> Any:
    """``json.loads`` that never raises: malformed or abusive input gives ``None``."""
    try:
        return json.loads(text)
    except (ValueError, RecursionError, MemoryError):
        return None


# --------------------------------------------------------------------------- #
# Host discovery tools
# --------------------------------------------------------------------------- #
def _plain_host_line(b: _Builder, line: str, source: str = "") -> None:
    """``host``, ``host,ip,source`` or a URL on one line of a plain list."""
    if "://" in line and " " not in line:
        b.url(line, source)
        return
    parts = [p.strip() for p in line.split(",")[:8]]
    ips, sources = [], []
    for part in parts[1:]:
        if _is_ip(part.strip("[]")):
            ips.append(part)
        elif part:
            sources.append(part)
    extra = {"sources": _texts(sources, 60)} if sources else None
    b.host(parts[0], source, ips=_ips(ips), extra=extra, dotted=True)


def parse_host_list(text: Any, *, scope: Any = None, tool: str = "hostlist") -> ToolImport:
    """One host per line (``host`` or ``host,ip``); ``#`` comments and URLs are accepted."""
    b = _Builder(tool, scope, text)
    for line in b.lines():
        if not line.startswith("#"):
            _plain_host_line(b, line)
    return b.done()


def parse_assetfinder(text: Any, *, scope: Any = None) -> ToolImport:
    """assetfinder output: one host per line."""
    return parse_host_list(text, scope=scope, tool="assetfinder")


def parse_subfinder(text: Any, *, scope: Any = None) -> ToolImport:
    """subfinder output: plain lines, or ``-oJ`` JSON lines (``host``, ``input``, ``source``)."""
    b = _Builder("subfinder", scope, text)
    for kind, rec in b.records():
        if kind == "text":
            _plain_host_line(b, rec)
            continue
        sources = _list(rec.get("sources")) or _list(rec.get("source"))
        extra = {"sources": _texts(sources, 60), "input": _text(rec.get("input"), 253)}
        if not b.host(rec.get("host"), ips=_ips([_str(rec.get("ip"), 64)]), extra=extra):
            if not _str(rec.get("host")).strip():
                b.result.skip(_brief(rec), "no host field")
    return b.done()


_AMASS_EDGE = re.compile(
    r"^(\S{1,300}) \((\w{1,20})\) --> (\w{1,30}) --> (\S{1,300}) \((\w{1,20})\)$"
)


def parse_amass(text: Any, *, scope: Any = None) -> ToolImport:
    """amass output: JSON lines (``name``, ``addresses``), plain names or v4 relation lines.

    In relation lines only the queried name (and a ``node`` child) becomes a host;
    address and CNAME targets are attached to it.
    """
    b = _Builder("amass", scope, text)
    for kind, rec in b.records():
        if kind == "json":
            addresses = rec.get("addresses")
            ips = [a.get("ip") for a in addresses[:MAX_LIST_ITEMS * 4]
                   if isinstance(a, dict)] if isinstance(addresses, list) else []
            extra = {
                "domain": _text(rec.get("domain"), 253),
                "tag": _text(rec.get("tag"), 40),
                "sources": _texts(rec.get("sources") or rec.get("source"), 60),
            }
            if not b.host(rec.get("name"), ips=_ips(ips), extra=extra):
                if not _str(rec.get("name")).strip():
                    b.result.skip(_brief(rec), "no name field")
            continue
        edge = _AMASS_EDGE.match(rec)
        if edge is None:
            _plain_host_line(b, rec)
            continue
        left, left_type, relation, right, right_type = edge.groups()
        if left_type != "FQDN":
            b.result.skip(rec, "not a host relation")
            continue
        relation = relation.lower()
        ips = _ips([right]) if right_type == "IPAddress" else []
        cnames = _names([right]) if relation == "cname_record" else []
        b.host(left, ips=ips, cnames=cnames, dotted=True)
        if relation == "node" and right_type == "FQDN":
            b.host(right, dotted=True)
    return b.done()


_BRACKETS = re.compile(r"\[([^\[\]]{0,512})\]")
_RECORD_TYPES = frozenset({"A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "PTR", "SRV", "CAA"})


def parse_dnsx(text: Any, *, scope: Any = None) -> ToolImport:
    """dnsx output: JSON lines (``host``, ``a``, ``aaaa``, ``cname``) or ``host [A] [ip]`` lines.

    TXT records are not kept; they routinely hold verification tokens.
    """
    b = _Builder("dnsx", scope, text)
    for kind, rec in b.records():
        if kind == "json":
            extra = {
                "rcode": _text(rec.get("status_code"), 20),
                "ns": _names(rec.get("ns")),
                "mx": _names(rec.get("mx")),
            }
            ips = _ips(_list(rec.get("a")) + _list(rec.get("aaaa")))
            if not b.host(rec.get("host"), ips=ips, cnames=_names(rec.get("cname")), extra=extra):
                if not _str(rec.get("host")).strip():
                    b.result.skip(_brief(rec), "no host field")
            continue
        token, _, rest = rec.partition(" ")
        groups = [g.strip() for g in _BRACKETS.findall(rest)[:MAX_LIST_ITEMS]]
        record_type, ips, cnames = "", [], []
        for group in groups:
            if group.upper() in _RECORD_TYPES:
                record_type = group.upper()
            elif _is_ip(group):
                ips.append(group)
            elif record_type == "CNAME":
                cnames.append(group)
        if rest.strip() and not groups:
            b.result.skip(rec, "unrecognised line")
            continue
        b.host(token, ips=_ips(ips), cnames=_names(cnames), dotted=True)
    return b.done()


# --------------------------------------------------------------------------- #
# HTTP probing and crawling tools
# --------------------------------------------------------------------------- #
_MIME = re.compile(r"^[\w.+-]{1,60}/[\w.+-]{1,60}(?:\s{0,3};[^\[\]]{0,100})?$")
_STATUS_CHAIN = re.compile(r"^\d{3}(?:\s{0,2},\s{0,2}\d{3}){0,10}$")


def _httpx_plain(b: _Builder, line: str) -> None:
    token, _, rest = line.partition(" ")
    if "://" not in token:
        b.result.skip(line, "unrecognised line")
        return
    status = length = None
    content_type = title = ""
    fields: list = []
    for group in _BRACKETS.findall(rest)[:20]:
        group = group.strip()
        if status is None and _STATUS_CHAIN.match(group):
            status = _status(group[:3])
            if "," in group:
                fields.append(_text(group, 60))
        elif length is None and group.isascii() and group.isdigit():
            length = _int(group)
        elif not content_type and _MIME.match(group):
            content_type = _text(group, 120)
        elif group and not title:
            title = _text(group)
        elif group:
            fields.append(_text(group))
    url = b.url(token, status=status, title=title, content_length=length,
                content_type=content_type, extra={"fields": [f for f in fields if f]})
    if url:
        b.host(_url_host(url), "httpx")


def parse_httpx(text: Any, *, scope: Any = None) -> ToolImport:
    """ProjectDiscovery httpx output: ``-json`` lines or the plain bracketed format.

    Each probed URL is added to ``urls`` and its hostname (with the ``a`` / ``cname``
    records httpx resolved) to ``hosts``. Response headers and bodies are ignored.
    """
    b = _Builder("httpx", scope, text)
    for kind, rec in b.records():
        if kind == "text":
            _httpx_plain(b, rec)
            continue
        raw = _str(rec.get("url"), 8_300).strip()
        if not raw:
            b.result.skip(_brief(rec), "no url field")
            continue
        if rec.get("failed") is True:
            b.result.skip(raw, "probe failed")
            continue
        extra = {
            "webserver": _text(rec.get("webserver"), 120),
            "method": _text(rec.get("method"), 12),
            "input": _display(rec.get("input"), 253),
            "location": _display(rec.get("location")),
            "final_url": _display(rec.get("final_url")),
            "words": _int(rec.get("words")),
            "lines": _int(rec.get("lines")),
            "cdn": _text(rec.get("cdn_name"), 60),
        }
        url = b.url(
            raw,
            status=_status(rec.get("status_code")),
            title=_text(rec.get("title")),
            tech=_texts(rec.get("tech") or rec.get("technologies")),
            content_length=_int(rec.get("content_length")),
            content_type=_text(rec.get("content_type"), 120),
            extra=extra,
        )
        if not url:
            continue
        # httpx puts the resolved address in "host" (newer builds: "host_ip").
        ips = _ips(_list(rec.get("a")) + _list(rec.get("aaaa"))
                   + [_str(rec.get("host"), 64), _str(rec.get("host_ip"), 64)])
        b.host(_url_host(url), ips=ips, cnames=_names(rec.get("cname")))
    return b.done()


def _is_static(url: str) -> bool:
    path = urlsplit(url).path
    name = path.rsplit("/", 1)[-1]
    return "." in name and name.rsplit(".", 1)[-1].lower() in STATIC_EXTENSIONS


def parse_gau_waybackurls(text: Any, *, scope: Any = None, drop_static: bool = False,
                          tool: str = "gau") -> ToolImport:
    """gau / waybackurls output: one URL per line (or gau ``--json`` lines), de-duplicated.

    With ``drop_static`` images, fonts, stylesheets and media are skipped and counted;
    scripts and documents are kept.
    """
    b = _Builder(tool, scope, text)
    for kind, rec in b.records():
        raw = _str(rec.get("url"), 8_300) if kind == "json" else rec
        if not raw.strip():
            b.result.skip(_brief(rec), "no url field")
            continue
        if "://" not in raw or " " in raw.strip():
            b.result.skip(raw, "unrecognised line")
            continue
        if drop_static:
            try:
                static = _is_static(canonical_url(raw))
            except (ValueError, UnicodeError):
                static = False
            if static:
                b.result.skip(raw, "static asset")
                continue
        b.url(raw)
    return b.done()


def parse_katana(text: Any, *, scope: Any = None) -> ToolImport:
    """katana output: JSON lines (``request.endpoint`` / ``method``) or plain URL lines.

    Request and response headers and bodies are never kept.
    """
    b = _Builder("katana", scope, text)
    for kind, rec in b.records():
        if kind == "text":
            token = rec.rsplit(" ", 1)[-1]
            if "://" in token:
                b.url(token)
            else:
                b.result.skip(rec, "unrecognised line")
            continue
        request = rec.get("request") if isinstance(rec.get("request"), dict) else rec
        response = rec.get("response") if isinstance(rec.get("response"), dict) else {}
        raw = _str(request.get("endpoint"), 8_300).strip()
        if not raw:
            b.result.skip(_brief(rec), "no endpoint field")
            continue
        headers = response.get("headers") if isinstance(response.get("headers"), dict) else {}
        content_type = headers.get("content_type") or headers.get("content-type") \
            or headers.get("Content-Type")
        extra = {
            "method": _text(request.get("method"), 12).upper(),
            "tag": _text(request.get("tag"), 40),
            "attribute": _text(request.get("attribute"), 40),
            "found_at": _display(request.get("source")),
        }
        b.url(
            raw,
            status=_status(response.get("status_code")),
            tech=_texts(response.get("technologies")),
            content_length=_int(response.get("content_length")),
            content_type=_text(content_type, 120),
            extra=extra,
        )
    return b.done()


_FFUF_COLUMNS = {
    "url": "url", "status_code": "status", "status": "status",
    "content_length": "length", "length": "length",
    "content_words": "words", "words": "words",
    "content_lines": "lines", "lines": "lines",
    "content_type": "content-type", "content-type": "content-type",
    "redirectlocation": "redirectlocation", "fuzz": "FUZZ",
}


def _ffuf_result(b: _Builder, rec: dict) -> None:
    raw = _str(rec.get("url"), 8_300).strip()
    if not raw:
        b.result.skip(_brief(rec), "no url field")
        return
    fuzz = rec.get("input")
    if isinstance(fuzz, dict):
        fuzz = fuzz.get("FUZZ")
    extra = {
        "words": _int(rec.get("words")),
        "lines": _int(rec.get("lines")),
        "redirect": _display(rec.get("redirectlocation")),
        "input": _text(fuzz if fuzz is not None else rec.get("FUZZ"), 200),
    }
    b.url(
        raw,
        status=_status(rec.get("status")),
        content_length=_int(rec.get("length")),
        content_type=_text(rec.get("content-type"), 120),
        extra=extra,
    )


def parse_ffuf(text: Any, *, scope: Any = None) -> ToolImport:
    """ffuf output: the JSON report (``results[]``), JSON lines, or the CSV report.

    ``commandline`` and ``config`` are ignored: they repeat the headers and cookies
    the researcher passed to ffuf.
    """
    b = _Builder("ffuf", scope, text)
    head = b.text.lstrip()
    if head.startswith("{"):
        doc = _loads(head)
        if isinstance(doc, dict) and isinstance(doc.get("results"), list):
            results = doc["results"]
            if len(results) > MAX_LINES:
                b.result.warn(f"stopped after {MAX_LINES} results")
            for item in results[:MAX_LINES]:
                if isinstance(item, dict):
                    _ffuf_result(b, item)
                else:
                    b.result.skip(str(item)[:120], "not a JSON object")
            return b.done()
        for kind, rec in b.records():
            if kind == "json":
                _ffuf_result(b, rec)
            else:
                b.result.skip(rec, "unrecognised line")
        return b.done()
    columns: Optional[dict] = None
    try:
        for row in csv.reader(b.lines()):
            cells = [c.strip() for c in row[:64]]
            if columns is None:
                lowered = [c.lower() for c in cells]
                if "url" in lowered:
                    columns = {i: _FFUF_COLUMNS[c] for i, c in enumerate(lowered)
                               if c in _FFUF_COLUMNS}
                    continue
                columns = {}
                b.result.warn("no CSV header row; only URL columns are read")
            if columns:
                _ffuf_result(b, {name: cells[i] for i, name in columns.items() if i < len(cells)})
            else:
                urls = [c for c in cells if "://" in c]
                if urls:
                    _ffuf_result(b, {"url": urls[0]})
                elif any(cells):
                    b.result.skip(",".join(cells), "unrecognised line")
    except csv.Error:
        b.result.warn("CSV parsing stopped at a malformed row")
    return b.done()


# --------------------------------------------------------------------------- #
# nuclei
# --------------------------------------------------------------------------- #
_TEMPLATE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_NUCLEI_PLAIN = re.compile(
    r"^\[([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\] \[([a-z0-9-]{1,20})\] \[([a-z]{1,12})\] "
    r"(\S{1,8300})(?: \[([^\[\]]{0,2000})\])?"
)


def _severity(value: Any) -> tuple[str, str]:
    """Map a template severity to RAVEN's four review priorities.

    Returns ``(mapped, original)``; ``original`` is empty when nothing was changed.
    """
    raw = _str(value, 40).strip().lower()
    if raw in SEVERITIES:
        return raw, ""
    if raw == "critical":
        return "high", "critical"
    return "info", clip(raw, 20) if raw else "unspecified"


def _extracted(values: Any, secretive: bool) -> list:
    out: list = []
    for item in _list(values, MAX_EXTRACTED):
        item = bound(item, MAX_SCRUB_CHARS).strip()
        if secretive:
            item = redact(item)
        elif "://" in item:
            item = _scrub(_redact_url(item))
        else:
            item = _LONG_TOKEN.sub(lambda m: redact(m.group(0)), _scrub(item))
        item = clip(item, 200)
        if item and item not in out:
            out.append(item)
    return out


def _nuclei_record(b: _Builder, rec: dict) -> None:
    template_id = _str(rec.get("template-id") or rec.get("templateID"), 200).strip()
    if not _TEMPLATE_ID.fullmatch(template_id):
        b.result.skip(_brief(rec), "no template id")
        return
    info = rec.get("info") if isinstance(rec.get("info"), dict) else {}
    target = rec.get("host")
    matched = _str(rec.get("matched-at") or rec.get("matched"), 8_300).strip()
    host = _host_of(target) or _host_of(matched) or _host_of(rec.get("url")) \
        or _host_of(rec.get("ip"))
    if not host:
        b.result.skip(template_id, "no valid host")
        return
    if not b.host_allowed(host) or not b.host_allowed(_host_of(matched) or host):
        b.result.skip(f"{template_id} {matched or host}", _REASON_SCOPE)
        return
    url = ""
    for candidate in (matched, _str(rec.get("url"), 8_300), _str(target, 8_300)):
        if "://" in candidate:
            try:
                url = _redact_url(canonical_url(candidate))
                break
            except (ValueError, UnicodeError):
                continue
    severity, original = _severity(info.get("severity") or rec.get("severity"))
    tags = _texts(info.get("tags"), 64)
    lowered = template_id.lower()
    secretive = any(w in lowered for w in _SECRET_TEMPLATE_WORDS) or any(
        w in tag.lower() for tag in tags for w in _SECRET_TEMPLATE_WORDS)
    classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
    extra = {
        "type": _text(rec.get("type"), 20),
        "matcher_name": _text(rec.get("matcher-name") or rec.get("matcher_name"), 120),
        "extractor_name": _text(rec.get("extractor-name") or rec.get("extractor_name"), 120),
        "ip": (_ips([_str(rec.get("ip"), 64)]) or [""])[0],
        "cve": _texts(classification.get("cve-id"), 30, 10),
        "cwe": _texts(classification.get("cwe-id"), 30, 10),
    }
    if original:
        extra["original_severity"] = original
    if rec.get("curl-command") or rec.get("request") or rec.get("response"):
        extra["raw_exchange"] = "dropped"
    references = [r for r in _texts(info.get("reference"), 300, 20)
                  if r.startswith(("https://", "http://"))]
    b.finding({
        "template_id": template_id,
        "name": _text(info.get("name")) or template_id,
        "severity": severity,
        "host": host,
        "url": url,
        "matched_at": _display(matched or _str(target, 8_300), 500),
        "description": _text(info.get("description"), MAX_DESCRIPTION),
        "reference": references,
        "tags": tags,
        "extracted_results": _extracted(
            rec.get("extracted-results") or rec.get("extracted_results"), secretive),
        "status": STATUS_CANDIDATE,
        "source": "nuclei",
        "extra": {k: v for k, v in extra.items() if v not in ("", [], None)},
    })
    b.host(host, "nuclei")


def parse_nuclei(text: Any, *, scope: Any = None) -> ToolImport:
    """nuclei output: JSON lines (or a JSON array export) and the plain bracketed lines.

    Each result becomes a candidate::

        {template_id, name, severity, host, url, matched_at, description, reference,
         tags, extracted_results, status: "candidate-imported", source, extra}

    ``severity`` is one of info / low / medium / high: ``critical`` is mapped to
    ``high`` and an unknown value to ``info``, with the original kept in
    ``extra["original_severity"]``. ``curl-command``, ``request`` and ``response``
    are dropped. ``url`` and ``matched_at`` are display values with credential-looking
    query values masked. A result whose target or matched host is outside the scope
    is skipped and counted. The target host is added to ``hosts``.
    """
    b = _Builder("nuclei", scope, text)
    for kind, rec in b.records():
        if kind == "json":
            _nuclei_record(b, rec)
            continue
        plain = _NUCLEI_PLAIN.match(rec)
        if plain is None:
            b.result.skip(rec, "unrecognised line")
            continue
        ident, kind_name, severity, target, extracted = plain.groups()
        template_id, _, matcher = ident.partition(":")
        _nuclei_record(b, {
            "template-id": template_id, "matcher-name": matcher, "type": kind_name,
            "info": {"severity": severity}, "host": target, "matched-at": target,
            "extracted-results": [v.strip().strip('"') for v in (extracted or "").split(",")],
        })
    return b.done()


# --------------------------------------------------------------------------- #
# Port scanners
# --------------------------------------------------------------------------- #
def parse_naabu(text: Any, *, scope: Any = None) -> ToolImport:
    """naabu output: ``host:port`` lines or JSON lines (``host`` / ``ip`` / ``port``).

    Open ports are recorded under ``extra["ports"]`` of the host; no URL is invented.
    """
    b = _Builder("naabu", scope, text)
    for kind, rec in b.records():
        if kind == "text":
            token = rec.split()[0][:600]
            if _is_ip(token):
                host, port_text = token, None
            else:
                host, port_text = _split_host_port(token)
            port = _port(port_text)
            if port_text is not None and port is None:
                b.result.skip(rec, "invalid port")
                continue
            ports = [{"port": port, "protocol": "tcp", "state": "open"}] if port else []
            b.host(host, extra={"ports": ports}, dotted=True)
            continue
        port_value, protocol = rec.get("port"), rec.get("protocol")
        if isinstance(port_value, dict):
            protocol = port_value.get("Protocol", port_value.get("protocol", protocol))
            port_value = port_value.get("Port", port_value.get("port"))
        port = _port(port_value)
        ip = _str(rec.get("ip"), 64)
        raw = _str(rec.get("host"), 600).strip() or ip
        if not raw.strip():
            b.result.skip(_brief(rec), "no host field")
            continue
        if port is None:
            b.result.skip(_brief(rec), "invalid port")
            continue
        protocol = _str(protocol, 8).lower() if isinstance(protocol, str) else "tcp"
        entry = {"port": port, "protocol": protocol if protocol in ("tcp", "udp") else "tcp",
                 "state": "open"}
        b.host(raw, ips=_ips([ip]), extra={"ports": [entry]})
    return b.done()


class _XmlLimit(Exception):
    """The XML document exceeded a structural cap."""


class _XmlRefused(Exception):
    """The XML document declares a DTD or an entity."""


class _NmapReader:
    """Streaming reader over nmap's XML: keeps only hosts, names and open ports."""

    def __init__(self, builder: _Builder):
        self.b = builder
        self.stack: list = []
        self.elements = 0
        self.root = ""
        self.host: Optional[dict] = None
        self.port: Optional[dict] = None
        self.hosts_seen = 0

    def start(self, name: str, attrs: dict) -> None:
        self.elements += 1
        if self.elements > MAX_XML_ELEMENTS or len(self.stack) >= MAX_XML_DEPTH:
            raise _XmlLimit("element limit reached")
        parent = self.stack[-1] if self.stack else ""
        self.stack.append(name)
        if not parent:
            self.root = name
            return
        if name == "host" and parent == "nmaprun":
            self.host = {"state": "", "addrs": [], "names": [], "ptr": [], "ports": []}
        elif self.host is None:
            return
        elif name == "status" and parent == "host":
            self.host["state"] = attrs.get("state", "")[:20]
        elif name == "address" and parent == "host":
            if attrs.get("addrtype", "") in ("ipv4", "ipv6"):
                self.host["addrs"].append(attrs.get("addr", "")[:64])
        elif name == "hostname" and parent == "hostnames":
            target = "names" if attrs.get("type", "") == "user" else "ptr"
            if len(self.host[target]) < MAX_LIST_ITEMS:
                self.host[target].append(attrs.get("name", "")[:300])
        elif name == "port" and parent == "ports":
            self.port = {"port": _port(attrs.get("portid")),
                         "protocol": attrs.get("protocol", "")[:8].lower(), "state": ""}
        elif self.port is not None and parent == "port":
            if name == "state":
                self.port["state"] = attrs.get("state", "")[:20]
            elif name == "service":
                for key in ("name", "product", "version", "extrainfo", "tunnel"):
                    value = _text(attrs.get(key, ""), 120)
                    if value:
                        self.port["service" if key == "name" else key] = value

    def end(self, name: str) -> None:
        if self.stack:
            self.stack.pop()
        if name == "port" and self.port is not None:
            port, self.port = self.port, None
            if (self.host is not None and port["state"] == "open" and port["port"]
                    and port["protocol"] in ("tcp", "udp", "sctp")
                    and len(self.host["ports"]) < MAX_PORTS_PER_HOST):
                self.host["ports"].append(port)
        elif name == "host" and self.host is not None and "host" not in self.stack:
            host, self.host, self.port = self.host, None, None
            self._finish(host)

    def _finish(self, host: dict) -> None:
        self.hosts_seen += 1
        ips = _ips(host["addrs"])
        label = (host["names"] or ips or ["host"])[0]
        if host["state"] and host["state"] != "up":
            self.b.result.skip(label, "host not up")
            return
        extra = {"ports": host["ports"], "ptr": _names(host["ptr"])}
        if host["names"]:
            for name in host["names"]:
                self.b.host(name, ips=ips, extra=_copy(extra))
        elif ips:
            self.b.host(ips[0], ips=ips[1:], extra=extra)
        else:
            self.b.result.skip(label, "no address")


def _refuse_dtd(*_args: Any) -> None:
    raise _XmlRefused("DTD or entity declaration")


_BARE_NMAP_DOCTYPE = re.compile(r"<!DOCTYPE\s{1,8}nmaprun\s{0,8}>")
_DTD_MARKER = re.compile(r"<!\s{0,8}(?:DOCTYPE|ENTITY)", re.IGNORECASE)


def parse_nmap_xml(text: Any, *, scope: Any = None) -> ToolImport:
    """nmap ``-oX`` output: hosts that are up, their open ports and service details.

    A host is the name the researcher scanned (``hostname type="user"``) or, without
    one, its address. Reverse-DNS names are kept under ``extra["ptr"]`` only. Script
    output is ignored. A truncated document yields the hosts read so far plus a
    warning.

    Raises :class:`ImportError_` when the text is not an nmap XML document, or when it
    declares an entity or any DOCTYPE other than nmap's own bare ``<!DOCTYPE nmaprun>``.
    """
    b = _Builder("nmap", scope, text)
    start = b.text.find("<")
    if start < 0:
        raise ImportError_("no XML document found")
    # The harmless declaration nmap writes is removed; anything else DTD-like is refused
    # before a parser sees it, and the parser refuses it again.
    doc = _BARE_NMAP_DOCTYPE.sub("", b.text[start:], count=1)
    if _DTD_MARKER.search(doc):
        raise ImportError_("XML with a DOCTYPE or ENTITY declaration is refused")
    reader = _NmapReader(b)
    parser = _expat.ParserCreate()
    parser.StartElementHandler = reader.start
    parser.EndElementHandler = reader.end
    parser.StartDoctypeDeclHandler = _refuse_dtd
    parser.EntityDeclHandler = _refuse_dtd
    parser.UnparsedEntityDeclHandler = _refuse_dtd
    parser.ExternalEntityRefHandler = _refuse_dtd
    try:
        parser.Parse(doc, True)
    except _XmlRefused:
        raise ImportError_("XML with a DOCTYPE or ENTITY declaration is refused") from None
    except _XmlLimit:
        b.result.warn("XML structure limit reached; later hosts were not read")
    except (_expat.ExpatError, ValueError, RecursionError) as exc:
        if reader.root != "nmaprun":
            raise ImportError_("not a well-formed nmap XML document") from None
        b.result.warn(f"XML is not well formed ({clip(exc, 80)}); kept the hosts read so far")
    if reader.root != "nmaprun":
        raise ImportError_("not an nmap XML document (root element is not nmaprun)")
    b.result.meta["hosts_in_file"] = reader.hosts_seen
    return b.done()


# --------------------------------------------------------------------------- #
# Detection and dispatch
# --------------------------------------------------------------------------- #
def _brief(rec: Any) -> str:
    """Short description of a record for the skip list: its keys only, never values."""
    if isinstance(rec, dict):
        return "record with keys: " + ", ".join(sorted(str(k)[:30] for k in list(rec)[:12]))
    return str(rec)[:200]


def _json_kind(rec: dict) -> Optional[str]:
    keys = rec.keys()
    if "template-id" in keys or "templateID" in keys:
        return "nuclei"
    if isinstance(rec.get("request"), dict) and "endpoint" in rec["request"]:
        return "katana"
    if "url" in keys:
        if keys & {"status_code", "webserver", "tech", "content_length", "failed", "scheme"}:
            return "httpx"
        if "status" in keys and keys & {"length", "words", "lines", "input"}:
            return "ffuf"
        return "gau"
    if "port" in keys and keys & {"ip", "host"}:
        return "naabu"
    if "host" in keys and (keys & {"a", "aaaa", "cname", "resolver", "ns", "mx", "soa", "ptr"}
                           or isinstance(rec.get("status_code"), str)):
        return "dnsx"
    if "name" in keys and keys & {"addresses", "domain", "tag"}:
        return "amass"
    if "host" in keys and keys & {"source", "sources", "input"}:
        return "subfinder"
    if "endpoint" in keys:
        return "katana"
    return None


def _plain_kind(line: str) -> Optional[str]:
    if _NUCLEI_PLAIN.match(line):
        return "nuclei"
    if _AMASS_EDGE.match(line):
        return "amass"
    token, _, rest = line.partition(" ")
    rest = rest.strip()
    if "://" in token:
        if not token.lower().startswith(("http://", "https://")):
            return None
        if not rest:
            return "urls"
        return "httpx" if rest.startswith("[") else None
    if _is_ip(token.strip("[]")):
        return "hostlist" if not rest else ("dnsx" if rest.startswith("[") else None)
    host, port = _split_host_port(token.split(",")[0])
    try:
        name = hostname(host[2:] if host.startswith("*.") else host)
    except (ValueError, UnicodeError):
        return None
    if "." not in name and not _is_ip(name):
        return None
    if port is not None:
        return "naabu" if _port(port) and not rest else None
    if not rest:
        return "hostlist"
    return "dnsx" if rest.startswith("[") else None


_DETECT_ORDER = ("nuclei", "katana", "httpx", "ffuf", "naabu", "dnsx", "amass", "subfinder",
                 "gau", "urls", "hostlist")


def detect_tool(text: Any) -> Optional[str]:
    """Guess which tool wrote ``text`` from a bounded sample; ``None`` when unsure.

    Returns one of :data:`TOOLS`. Plain host lists (subfinder, assetfinder and amass
    all write them) are reported as ``"hostlist"`` and plain URL lists as ``"urls"``.
    """
    sample, _ = _prepare(text, DETECT_SAMPLE_CHARS)
    head = sample.lstrip()
    if not head:
        return None
    if head.startswith("<"):
        return "nmap" if "<nmaprun" in head else None
    if head.startswith("{") and '"results"' in head[:65_536] and (
            '"commandline"' in head[:65_536] or '"config"' in head[:65_536]):
        return "ffuf"
    votes: dict = {}
    seen = 0
    for line in head.split("\n", MAX_LINES)[:2_000]:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if seen >= DETECT_SAMPLE_LINES:
            break
        seen += 1
        if line.startswith("{"):
            rec = _loads(line) if len(line) <= DETECT_SAMPLE_CHARS else None
            kind = _json_kind(rec) if isinstance(rec, dict) else None
        elif seen == 1 and "url" in [c.strip().lower() for c in line[:2_000].split(",")]:
            return "ffuf"
        elif len(line) > MAX_PLAIN_LINE_CHARS:
            kind = None
        else:
            kind = _plain_kind(line)
        if kind:
            votes[kind] = votes.get(kind, 0) + 1
    if not votes:
        if head.startswith(("{", "[")):
            doc = _loads(head) if len(sample) < DETECT_SAMPLE_CHARS else None
            if isinstance(doc, dict) and isinstance(doc.get("results"), list):
                return "ffuf"
            if isinstance(doc, list):
                for item in doc[:DETECT_SAMPLE_LINES]:
                    kind = _json_kind(item) if isinstance(item, dict) else None
                    if kind:
                        return kind
        return None
    best = max(votes.values())
    return next(k for k in _DETECT_ORDER if votes.get(k) == best)


_PARSERS = {
    "subfinder": parse_subfinder,
    "amass": parse_amass,
    "assetfinder": parse_assetfinder,
    "hostlist": parse_host_list,
    "dnsx": parse_dnsx,
    "httpx": parse_httpx,
    "nuclei": parse_nuclei,
    "ffuf": parse_ffuf,
    "gau": parse_gau_waybackurls,
    "katana": parse_katana,
    "naabu": parse_naabu,
    "nmap": parse_nmap_xml,
}


def import_tool_output(text: Any, *, tool: Optional[str] = None, scope: Any = None) -> ToolImport:
    """Parse ``text`` as the output of ``tool``, or of the tool :func:`detect_tool` finds.

    Raises ``ValueError`` for a ``tool`` name that is not in :data:`TOOLS`, and
    :class:`ImportError_` from the nmap parser (see :func:`parse_nmap_xml`). Text
    whose format cannot be recognised gives an empty result with a warning.
    """
    if tool is None:
        name = detect_tool(text)
        if name is None:
            result = ToolImport(tool="unknown")
            result.warn("tool output format not recognised; pass tool= explicitly")
            return result
    else:
        if not isinstance(tool, str):
            raise ValueError("tool must be a string")
        name = tool.strip().lower()
        name = _ALIASES.get(name, name)
        if name not in TOOLS:
            raise ValueError(f"unknown tool {clip(tool, 40)!r}; expected one of {', '.join(TOOLS)}")
    if name in ("waybackurls", "urls"):
        return parse_gau_waybackurls(text, scope=scope, tool=name)
    return _PARSERS[name](text, scope=scope)


def to_import_items(tool_import: ToolImport) -> list[str]:
    """Hosts, then URLs, of ``tool_import`` as plain strings for RAVEN's import path.

    Everything returned was validated, and was in scope when a scope was given to the
    parser. URLs are the exact canonical form (not the redacted display form), so
    treat the list as data, not as log output.
    """
    items: list[str] = []
    seen: set = set()
    for entry in list(tool_import.hosts) + list(tool_import.urls):
        value = entry.get("host") or entry.get("url") if isinstance(entry, dict) else None
        if isinstance(value, str) and value and value not in seen:
            seen.add(value)
            items.append(value)
    return items
