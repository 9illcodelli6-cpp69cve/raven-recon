"""Offline importer for Go ``govulncheck -json`` output.

A researcher who already ran ``govulncheck`` against a Go module they were
authorised to analyse can hand its saved ``-json`` output to RAVEN. This
importer reads that saved text and turns each reported Go advisory into a
*candidate for manual verification*, in the same :class:`ScannerImport` shape
:mod:`raven.importers.osv` returns and reusing the same
:mod:`raven.importers.scanner_reports` helpers: a plain dict with a factual
title, a neutral review priority, a confidence, the affected package location,
redacted evidence, references and ``status: "unverified"``.
**Signals are review priorities for a human, never verdicts.** A govulncheck
advisory is a lead to confirm by hand, never a finding.

Streaming message protocol (what makes this distinct from
:func:`raven.importers.osv.import_osv`): ``govulncheck -json`` does not emit one
JSON document. It emits a *stream* of JSON objects, concatenated or one per line
(JSONL), each a single-key message wrapper:

* ``{"osv": {...}}`` carries one OSV advisory record (``id`` ``"GO-YYYY-NNNN"``,
  ``aliases`` of CVE/GHSA ids, ``summary``, ``details``, ``affected[].package``
  and ``database_specific.url``). This is what defines an advisory.
* ``{"finding": {...}}`` reports a call-stack hit: ``osv`` (the ``GO-`` id it
  refers to), an optional ``fixed_version`` and a ``trace`` array of frames,
  each with ``module`` / ``package`` / ``function``. A finding supplies the
  concrete package/function location for its advisory.
* other message kinds (``config``, ``progress``) are read and ignored.

OSV-Scanner, by contrast, emits one document with a ``packages[].vulnerabilities``
array and per-record CVSS vectors; govulncheck emits this streaming osv/finding
protocol and a Go call-graph trace, and states no severity.

Limits, by design:

* Nothing is run, fetched, written or sent; ``govulncheck`` is never invoked.
  Only the handed-in text is transformed, and the stream is read with the
  standard-library ``json`` decoder and nothing else.
* A lead is emitted only for a ``GO-`` id that has an ``{"osv": ...}`` record;
  the record's own location falls back to ``affected[].package.name``, and any
  matching ``{"finding": ...}`` adds the concrete package/function location from
  its ``trace``. Leads are ordered by ``GO-`` id (deterministic).
* govulncheck does not rate severity, so the review priority is a single neutral
  value and the rating is recorded as ``"unrated"`` -- a review priority for a
  human, never a verdict.
* ``aliases`` (CVE/GHSA ids) are carried as neutral cross-references in
  ``extra``; the advisory's ``database_specific.url`` and ``references[].url``
  http(s) links are kept as references. No reference is ever followed.
* Package/module coordinates are not URLs, so ``scope`` cannot filter them:
  every candidate is kept and, when a ``scope`` is supplied, a warning records
  that it was not applied. Every field is bounded and redacted by the base
  helpers; no crafted string is ever invented or emitted. Input size and the
  number of stream messages are capped; past the cap the import is marked
  truncated. A malformed stream raises
  :class:`raven.importers.base.ImportError_`; a junk message inside an otherwise
  readable stream is skipped with a reason, never raised.
"""
from __future__ import annotations

import json
from typing import Any

from .base import ImportError_
from .scanner_reports import (
    MAX_REPORT_CHARS,
    STATUS_UNVERIFIED,
    VERIFY_NOTE,
    ScannerImport,
    _block,
    _candidate,
    _Collector,
    _cves,
    _cwes,
    _dict,
    _items,
    _line,
    _refs,
    _safe_title,
)

__all__ = [
    "TOOL",
    "FORMATS",
    "STATUS_UNVERIFIED",
    "VERIFY_NOTE",
    "REVIEW_PRIORITY",
    "UNRATED",
    "DEFAULT_CONFIDENCE",
    "CONFIDENCE_IMPORT_ONLY",
    "MAX_MESSAGES",
    "MAX_ID_CHARS",
    "MAX_PKG_CHARS",
    "MAX_LOCATION_CHARS",
    "MAX_ALIASES",
    "MAX_REFERENCES",
    "MAX_AFFECTED",
    "MAX_TRACE",
    "MAX_LOCATIONS",
    "ScannerImport",
    "import_govulncheck",
]

TOOL = "govulncheck"
FORMATS = ("govulncheck-json",)

# govulncheck does not rate severity. The review priority is therefore a single
# neutral value and the rating is recorded as "unrated"; it is a priority for a
# human to triage, never a verdict.
REVIEW_PRIORITY = "medium"
UNRATED = "unrated"

# A call-stack finding shows the advisory's symbol is reached in the researcher's
# own code, so it sits a little above an advisory that only matched an imported
# module. Both are leads to confirm, so neither reaches a tool's full certainty.
DEFAULT_CONFIDENCE = 0.5
CONFIDENCE_IMPORT_ONLY = 0.3

MAX_MESSAGES = 100_000     # stream messages read before the import is truncated
MAX_ID_CHARS = 100
MAX_PKG_CHARS = 200
MAX_LOCATION_CHARS = 500
MAX_ALIASES = 50           # entries of one ``aliases`` array
MAX_REFERENCES = 50        # entries of one ``references`` array
MAX_AFFECTED = 1_000       # ``affected`` entries read per record
MAX_TRACE = 200            # frames read from one finding's ``trace``
MAX_LOCATIONS = 20         # distinct locations kept per lead
MAX_FIXED = 20             # distinct ``fixed_version`` values kept per advisory


# --------------------------------------------------------------------------- #
# Stream loading (concatenated JSON objects and JSONL)
# --------------------------------------------------------------------------- #

def _stream_text(data: Any) -> str:
    """The stream as bounded text; empty is allowed (it yields no leads)."""
    if isinstance(data, str):
        text = data
    elif isinstance(data, (bytes, bytearray)):
        if len(data) > MAX_REPORT_CHARS:
            raise ImportError_(f"output is larger than {MAX_REPORT_CHARS} bytes")
        text = bytes(data).decode("utf-8", "replace")
    else:
        raise ImportError_("expected govulncheck -json output as str or bytes")
    if len(text) > MAX_REPORT_CHARS:
        raise ImportError_(f"output is larger than {MAX_REPORT_CHARS} characters")
    if text.startswith("\ufeff"):
        text = text[1:]
    return text


def _parse_stream(text: str) -> tuple[list, bool]:
    """Decode a stream of concatenated / newline-delimited JSON objects.

    Whitespace between objects is skipped, so both the concatenated and the JSONL
    shapes are read the same way. A malformed object raises :class:`ImportError_`;
    the message count is capped and the overflow is reported as truncation.
    """
    decoder = json.JSONDecoder()
    messages: list = []
    truncated = False
    idx = 0
    size = len(text)
    while idx < size:
        while idx < size and text[idx].isspace():
            idx += 1
        if idx >= size:
            break
        if len(messages) >= MAX_MESSAGES:
            truncated = True
            break
        try:
            obj, end = decoder.raw_decode(text, idx)
        except ValueError as exc:
            raise ImportError_(f"malformed govulncheck JSON stream: {str(exc)[:200]}") from None
        if end <= idx:                 # defensive: the decoder must advance
            break
        messages.append(obj)
        idx = end
    return messages, truncated


def _messages_of(data: Any) -> tuple[list, bool]:
    """Stream messages from text/bytes, or a pre-parsed list/dict of messages."""
    if isinstance(data, list):
        truncated = len(data) > MAX_MESSAGES
        return data[:MAX_MESSAGES], truncated
    if isinstance(data, dict):
        return [data], False
    return _parse_stream(_stream_text(data))


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def _affected_packages(record: dict) -> list:
    """Distinct ``affected[].package.name`` values from an OSV advisory record."""
    names: list = []
    for aff in _items(record.get("affected"), MAX_AFFECTED):
        if not isinstance(aff, dict):
            continue
        name = _line(_dict(aff.get("package")).get("name"), MAX_PKG_CHARS)
        if name and name not in names:
            names.append(name)
        if len(names) >= MAX_LOCATIONS:
            break
    return names


def _frame_label(frame: dict) -> str:
    """``package.function`` (or the best available part) from one trace frame."""
    pkg = _line(frame.get("package"), MAX_PKG_CHARS) or _line(frame.get("module"), MAX_PKG_CHARS)
    func = _line(frame.get("function"), MAX_ID_CHARS)
    if pkg and func:
        return _line(f"{pkg}.{func}", MAX_LOCATION_CHARS)
    return pkg or func


def _trace_label(trace: Any) -> str:
    """The concrete location from a finding's first usable trace frame."""
    for frame in _items(trace, MAX_TRACE):
        if isinstance(frame, dict):
            label = _frame_label(frame)
            if label:
                return label
    return ""


def _reference_urls(record: dict, db: dict) -> list:
    """Distinct http(s) links from ``database_specific.url`` and ``references``.

    A reference is an object with a ``url`` field (OSV's shape) or a bare URL
    string; any other shape contributes nothing. No reference is ever followed.
    """
    values: list = [db.get("url")]
    for ref in _items(record.get("references"), MAX_REFERENCES):
        values.append(ref.get("url") if isinstance(ref, dict) else ref)
    return _refs(values)


def _alias_list(value: Any) -> list:
    """Sanitised, distinct, non-empty entries of an ``aliases`` array."""
    out: list = []
    for item in _items(value, MAX_ALIASES):
        label = _line(item, MAX_ID_CHARS)
        if label and label not in out:
            out.append(label)
    return out


# --------------------------------------------------------------------------- #
# One advisory -> one candidate
# --------------------------------------------------------------------------- #

def _build_lead(c: _Collector, rid: str, record: dict, finding: Any) -> None:
    summary = record.get("summary")
    details = record.get("details")
    db = _dict(record.get("database_specific"))
    aliases = _alias_list(record.get("aliases"))
    affected = _affected_packages(record)

    labels = finding["labels"] if finding else []
    if labels:
        location = _line("; ".join(labels[:MAX_LOCATIONS]), MAX_LOCATION_CHARS)
    else:
        location = _line("; ".join(affected[:MAX_LOCATIONS]), MAX_LOCATION_CHARS)

    issue = _candidate(
        TOOL,
        label="govulncheck",
        title=_safe_title(summary),
        fallback=rid,
        severity=REVIEW_PRIORITY,
        tool_severity="",
        confidence=DEFAULT_CONFIDENCE if labels else CONFIDENCE_IMPORT_ONLY,
        tool_confidence=UNRATED,
        location=location,
        description=_block(details if details else summary),
        cwe=_cwes(_items(db.get("cwe_ids"), MAX_ALIASES) + [summary, details]),
        references=_reference_urls(record, db),
        rule_id=rid,
        extra={
            "kind": "dependency",
            "rating": UNRATED,
            "go_id": rid,
            "aliases": aliases,
            "cve": _cves(aliases),
            "affected_packages": affected,
            "call_stack_found": bool(labels),
            "traces": labels[:MAX_LOCATIONS],
            "fixed_versions": finding["fixed"] if finding else [],
            "finding_count": finding["count"] if finding else 0,
            "database_url": _line(db.get("url"), MAX_LOCATION_CHARS),
        },
    )
    # Package/module coordinates are not URLs, so the scope cannot be applied.
    c.add(f"{rid} {location}", issue, scoped=False)


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #

def import_govulncheck(text_or_obj: Any, *, scope: Any = None) -> ScannerImport:
    """Import Go ``govulncheck -json`` output into verify-by-hand leads.

    Reads the streaming ``{"osv": ...}`` / ``{"finding": ...}`` message protocol
    (concatenated JSON objects or JSONL). A lead is emitted for every ``GO-`` id
    that has an ``osv`` advisory record; a matching ``finding`` supplies the
    concrete package/function location from its ``trace`` (otherwise the record's
    own ``affected[].package.name`` is used). Leads are ordered by ``GO-`` id and
    returned in the :class:`ScannerImport` shape.

    govulncheck states no severity, so the review priority is a single neutral
    value and the rating is recorded as ``"unrated"`` -- a review priority for a
    human, never a verdict. ``aliases`` are carried as neutral cross-references
    and ``database_specific.url`` / ``references[].url`` as references. Each lead
    is an unverified lead, never a finding.

    Package/module coordinates are not URLs, so ``scope`` cannot filter them:
    every candidate is kept and, when a ``scope`` is supplied, a warning notes it
    was not applied. A malformed stream raises :class:`ImportError_`; a junk
    message inside an otherwise readable stream is skipped with a reason.
    """
    messages, truncated = _messages_of(text_or_obj)

    c = _Collector(TOOL, FORMATS[0], scope)
    records: dict = {}      # GO id -> first osv advisory record
    findings: dict = {}     # GO id -> {"labels", "fixed", "count"}

    for message in messages:
        if not isinstance(message, dict):
            c.skip("message", "message is not an object")
            continue
        osv = message.get("osv")
        finding = message.get("finding")
        if isinstance(osv, dict):
            rid = _line(osv.get("id"), MAX_ID_CHARS)
            if not rid:
                c.skip("osv", "advisory record has no GO id")
                continue
            records.setdefault(rid, osv)
        elif isinstance(finding, dict):
            rid = _line(finding.get("osv"), MAX_ID_CHARS)
            if not rid:
                c.skip("finding", "finding has no osv id")
                continue
            acc = findings.setdefault(rid, {"labels": [], "fixed": [], "count": 0})
            acc["count"] += 1
            fixed = _line(finding.get("fixed_version"), MAX_ID_CHARS)
            if fixed and fixed not in acc["fixed"] and len(acc["fixed"]) < MAX_FIXED:
                acc["fixed"].append(fixed)
            label = _trace_label(finding.get("trace"))
            if label and label not in acc["labels"] and len(acc["labels"]) < MAX_LOCATIONS:
                acc["labels"].append(label)
        else:
            # config / progress / any other message kind: read and ignored.
            c.skip("message", "not an osv or finding message")

    for rid in sorted(records):
        if c.full:
            break
        _build_lead(c, rid, records[rid], findings.get(rid))

    for rid in findings:
        if rid not in records:
            c.skip(rid, "finding references an advisory not in the stream")

    if truncated and not c.result.truncated:
        c.result.truncated = True
        c.warn(f"message limit of {MAX_MESSAGES} reached; remaining stream was not read")

    return c.finish(
        messages=len(messages),
        advisories=len(records),
        findings=sum(acc["count"] for acc in findings.values()),
    )
