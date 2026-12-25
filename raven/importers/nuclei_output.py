"""Offline importer for nuclei's own native JSON/JSONL output.

The researcher ran nuclei (``-json`` / ``-jsonl``) against a target they were
authorised to test and saved the result. This importer reads that saved output
and turns each match into a *candidate for manual verification*, in the same
shape :mod:`raven.importers.scanner_reports` uses: a plain dict with a factual
title, nuclei's severity mapped to RAVEN's ``info``/``low``/``medium``/``high``
review priority, a confidence, the matched location, redacted evidence, CWE/CVE
ids, references and ``status: "unverified"``. **Signals are review priorities,
never verdicts.** A match is a lead to verify by hand, never a finding.

This complements :mod:`scanner_reports`, which already reads nuclei's *SARIF*
export (``import_sarif``); this module reads nuclei's *native* records instead.

What it handles:

* a JSON array of records (``-json``/``-je`` export), a single JSON object, and
  JSONL (one JSON object per line, ``-jsonl``). All three are parsed, never run.
* Each record's fields: ``template-id``, ``info`` (``name``, ``severity``,
  ``tags``, ``description``, ``reference``, ``remediation``, ``classification``
  with ``cwe-id``/``cve-id``/``cvss-score``), ``type``, ``host``, ``matched-at``,
  ``matcher-name``, ``extracted-results`` and, when present, raw ``request`` /
  ``response`` blocks.

Limits, by design:

* Nothing is run, fetched, written or sent; nuclei is never invoked. Only the
  text or already-parsed object handed in is transformed.
* Parsing is defensive: a malformed JSONL line is skipped with a reason, never
  raised; a document that is empty, oversized, or not nuclei output at all
  raises :class:`raven.importers.base.ImportError_`.
* ``matched-at`` (else ``host``/``url``) is the location; an http(s) target
  becomes a ``url`` and is subject to ``scope``; a bare host/``host:port`` (dns,
  network, ssl templates) is scoped by host; a record with only a file path is
  kept and a warning says scope was not applied to it.
* ``critical`` maps to ``high``; ``info``/``unknown`` to ``info``; the original
  string stays in ``tool_severity``. A missing severity falls back to the CVSS
  score. The confidence is a fixed, neutral value — a tool's match is a lead.
* Evidence (``extracted-results``) is the researcher's OWN captured data,
  redacted and clipped; no crafted string is ever invented or emitted.
* If a ``request``/``response`` block is present, only its header section is
  previewed (the request line and bodies are dropped so no payload is echoed)
  and credential-bearing header values (``base.SENSITIVE_HEADERS``) are masked.
* Every field is bounded; items past the record cap are dropped and the result
  is marked truncated.
"""
from __future__ import annotations

import json
from typing import Any, Optional
from urllib.parse import urlsplit

from ..analyzers.base import clip
from .base import ImportError_, SENSITIVE_HEADERS
from .scanner_reports import (
    STATUS_UNVERIFIED,
    VERIFY_NOTE,
    MAX_EVIDENCE_CHARS,
    MAX_SOLUTION_CHARS,
    ScannerImport,
    _Collector,
    _block,
    _candidate,
    _canon,
    _cves,
    _cwes,
    _dict,
    _host,
    _int,
    _items,
    _line,
    _mask_text,
    _method,
    _parse_json,
    _refs,
    _safe_title,
    _scalar,
    _score,
    _score_severity,
    _show_url,
    _text,
    _text_of,
    _url_host,
)

__all__ = [
    "TOOL",
    "FORMATS",
    "STATUS_UNVERIFIED",
    "VERIFY_NOTE",
    "MATCH_CONFIDENCE",
    "MAX_RECORDS",
    "MAX_HTTP_PREVIEW_CHARS",
    "ScannerImport",
    "import_nuclei_output",
]

TOOL = "nuclei"
FORMATS = ("nuclei-json", "nuclei-json-array", "nuclei-jsonl")

# A nuclei match is a template hit a human still has to verify, so the certainty
# of the observation is kept at a single neutral value, never a verdict.
MATCH_CONFIDENCE = 0.5

MAX_RECORDS = 50_000
MAX_HTTP_PREVIEW_CHARS = 1_024
MAX_BLOCK_INPUT_CHARS = 16_384

# nuclei severity string -> RAVEN review priority. "critical" collapses to the
# four-step scale; "info"/"unknown" are the lowest priority.
_NUCLEI_SEVERITY = {
    "critical": "high", "high": "high", "medium": "medium", "low": "low",
    "info": "info", "informational": "info", "unknown": "info", "none": "info",
}

# Protocols whose match target is a host (or host:port), not an http(s) URL and
# not a file path. Anything else with no URL is kept as a location, like a SARIF
# code location, and is not subject to the scope.
_HOST_TYPES = frozenset({
    "network", "dns", "ssl", "tcp", "tls", "whois", "websocket", "ws", "wss",
})


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def _str_list(value: Any, limit: int = 50) -> list:
    """A list of raw values from a field nuclei writes as a list or a string."""
    if isinstance(value, list):
        return value[:limit]
    if isinstance(value, str):
        return value.split(",")[:limit] if value else []
    return [value]


def _names(value: Any, limit: int = 200) -> str:
    """A short, redacted, single-line join of author-style names."""
    parts = [_scalar(item, 80).strip() for item in _str_list(value, 20)]
    return _line("; ".join(part for part in parts if part), limit)


def _tags(value: Any) -> list:
    """Distinct, bounded tag strings (nuclei stores them as a list or CSV)."""
    out: list = []
    for item in _str_list(value, 200):
        tag = _line(item, 60)
        if tag and tag not in out:
            out.append(tag)
        if len(out) >= 50:
            break
    return out


def _host_port(value: Any) -> tuple[str, Optional[int]]:
    """``(host, port)`` from a bare target such as ``host``, ``host:port`` or ``[v6]:port``."""
    text = _scalar(value, 300).strip()
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0].split("?", 1)[0]
    if not text:
        return "", None
    if text.startswith("["):
        end = text.find("]")
        if end != -1:
            rest = text[end + 1:]
            port = None
            if rest.startswith(":") and rest[1:].isascii() and rest[1:].isdigit():
                port = _int(rest[1:], 1, 65535)
            return _host(text[1:end]), port
    host_part, sep, port_part = text.rpartition(":")
    if sep and port_part.isascii() and port_part.isdigit():
        port = _int(port_part, 1, 65535)
        if port is not None:
            return _host(host_part), port
    return _host(text), None


def _mask_headers(text: str) -> str:
    """Redact the value of every credential-bearing header, then mask tokens."""
    masked: list = []
    for line in text.split("\n"):
        name, sep, value = line.partition(":")
        if sep and name.strip().lower() in SENSITIVE_HEADERS and value.strip():
            masked.append(f"{name}: [redacted]")
        else:
            masked.append(line)
    return _mask_text("\n".join(masked))


def _header_preview(block: Any, *, is_request: bool) -> str:
    """A bounded, header-masked preview of an HTTP block; bodies are dropped.

    The request line is dropped as well, so a path or query nuclei sent is never
    echoed back; only header lines (with credential values masked) are kept.
    """
    text = _scalar(block, MAX_BLOCK_INPUT_CHARS)
    if not text.strip():
        return ""
    head = text.replace("\r\n", "\n").replace("\r", "\n").split("\n\n", 1)[0]
    lines = head.split("\n")
    if is_request:
        lines = lines[1:]
    return clip(_mask_headers("\n".join(lines)), MAX_HTTP_PREVIEW_CHARS)


def _request_method(block: Any) -> str:
    """The method token from the first line of a raw request block, validated."""
    text = _scalar(block, 2_000).replace("\r", "\n")
    first = text.split("\n", 1)[0]
    return _method(first.split(" ", 1)[0]) if first else ""


def _is_nuclei_record(record: Any) -> bool:
    return isinstance(record, dict) and (
        "template-id" in record or "templateID" in record or "template_id" in record
        or isinstance(record.get("info"), dict)
    )


# --------------------------------------------------------------------------- #
# Loading records
# --------------------------------------------------------------------------- #

def _load_records(data: Any) -> tuple[list, str, list]:
    """``(records, format, bad_lines)`` from text, bytes or an already-parsed object."""
    if isinstance(data, list):
        return data, "nuclei-json-array", []
    if isinstance(data, dict):
        return [data], "nuclei-json", []
    text = _text_of(data)                       # bounds size; raises when empty/oversized
    head = text.lstrip()[:1]
    if head == "[":
        doc = _parse_json(text)                 # a JSON array is one document; malformed -> raise
        if not isinstance(doc, list):
            raise ImportError_("not a nuclei report (JSON is not an array of records)")
        return doc, "nuclei-json-array", []
    if head == "{":
        try:
            doc = json.loads(text)              # a single pretty object, or the first JSONL line
        except ValueError:
            doc = None
        if isinstance(doc, dict):
            return [doc], "nuclei-json", []
        if isinstance(doc, list):
            return doc, "nuclei-json-array", []
        records: list = []
        bad: list = []
        for lineno, line in enumerate(text.split("\n"), 1):
            if not line.strip():
                continue
            try:
                records.append(json.loads(line))
            except ValueError:
                bad.append((lineno, line))       # a malformed line is a skipped record, not fatal
        if not records:
            raise ImportError_("not a nuclei report (no valid JSON lines)")
        return records, "nuclei-jsonl", bad
    raise ImportError_("not a nuclei report (expected a JSON object, array or JSONL)")


# --------------------------------------------------------------------------- #
# One record -> one candidate
# --------------------------------------------------------------------------- #

def _nuclei_record(c: _Collector, record: Any) -> None:
    if not isinstance(record, dict):
        c.skip("record", "record is not an object")
        return
    template_id = _line(
        record.get("template-id") or record.get("templateID") or record.get("template_id"), 200)
    info = _dict(record.get("info"))
    name = _safe_title(info.get("name"), 200)
    if not template_id and not name:
        c.skip("record", "no template-id or info.name")
        return
    ptype = _line(record.get("type"), 40)

    classification = _dict(info.get("classification"))
    raw_severity = _scalar(info.get("severity"), 40).strip()
    severity = _NUCLEI_SEVERITY.get(raw_severity.lower())
    if severity is None:
        score = _score(classification.get("cvss-score"))
        severity = _score_severity(score) if score is not None else "info"

    matched = _text(record.get("matched-at") or record.get("matched") or record.get("url"),
                    8_300).strip()
    host_field = record.get("host")
    url = _canon(matched) or _canon(host_field)
    host = ""
    port: Optional[int] = None
    location = ""
    if not url:
        target = matched or _scalar(host_field, 300).strip()
        if ptype in _HOST_TYPES:
            host, port = _host_port(target)
        location = _line(target, 500)
    has_target = bool(url or host)

    tags = _tags(info.get("tags"))
    cve = _cves(_str_list(classification.get("cve-id")) + [template_id] + tags)
    cwe = _cwes(_str_list(classification.get("cwe-id")) + tags)
    references = _refs(_str_list(info.get("reference")))
    extracted = [_scalar(item, 300) for item in _items(record.get("extracted-results"), 50)]
    method = _request_method(record.get("request"))

    issue = _candidate(
        "nuclei", title=name, fallback=template_id or ptype,
        severity=severity, tool_severity=_line(info.get("severity"), 40),
        confidence=MATCH_CONFIDENCE,
        url=_show_url(url), location=location, host=host,
        description=_block(info.get("description")),
        solution=_block(info.get("remediation"), MAX_SOLUTION_CHARS),
        evidence=_line("; ".join(part for part in extracted if part), MAX_EVIDENCE_CHARS),
        cwe=cwe, references=references, rule_id=template_id,
        extra={
            "type": ptype,
            "matcher_name": _line(record.get("matcher-name"), 120),
            "extractor_name": _line(record.get("extractor-name"), 120),
            "method": method,
            "matched_at": _show_url(url) or location,
            "template_path": _line(record.get("template-path") or record.get("template"), 300),
            "template_url": (_refs([record.get("template-url")]) or [""])[0],
            "tags": tags,
            "cve": cve,
            "cvss_score": _score(classification.get("cvss-score")),
            "cvss_metrics": _line(classification.get("cvss-metrics"), 120),
            "author": _names(info.get("author")),
            "ip": _host(record.get("ip")),
            "port": port,
            "request_headers": _header_preview(record.get("request"), is_request=True),
            "response_headers": _header_preview(record.get("response"), is_request=False),
        },
    )
    label = f"{template_id or '?'} {ptype} {_show_url(url) or location or host}"
    if c.add(label, issue, url=url, host=host, port=port, scoped=has_target) and url and method:
        c.request(method, url, clip(f"{method} {urlsplit(url).path or '/'}", 160),
                  ("scanner:nuclei",) + ((f"rule:{template_id}",) if template_id else ()))


def import_nuclei_output(text_or_obj: Any, *, scope: Any = None) -> ScannerImport:
    """Import nuclei's native output: a JSON array, a single object, or JSONL.

    Each record becomes one candidate in the :class:`ScannerImport` shape, and
    an http(s) match with a raw request block also yields one
    :class:`~raven.importers.base.ImportedRequest` (method and URL only).
    nuclei's severity maps to RAVEN's four-step review priority (``critical`` ->
    ``high``); a match is an unverified lead, never a finding.

    ``scope`` filters http(s) targets by URL and bare hosts by host; file/code
    locations are not URLs, so they are kept and a warning notes scope was not
    applied. Malformed JSONL lines are skipped with a reason; an empty,
    oversized, or non-nuclei document raises :class:`ImportError_`.
    """
    records, fmt, bad_lines = _load_records(text_or_obj)
    if records and not any(_is_nuclei_record(record) for record in records[:200]):
        raise ImportError_(
            "not a nuclei report (no records with a template-id or info object)")
    c = _Collector(TOOL, fmt, scope)
    for lineno, line in bad_lines:
        c.skip(f"line {lineno}: {line}", "malformed JSON line")
    truncated = len(records) > MAX_RECORDS
    for record in records[:MAX_RECORDS]:
        if c.full:
            break
        _nuclei_record(c, record)
    if truncated and not c.full:
        c.result.truncated = True
        c.warn(f"record limit of {MAX_RECORDS} reached; remaining records were not read")
    return c.finish(records=min(len(records), MAX_RECORDS), malformed_lines=len(bad_lines))
