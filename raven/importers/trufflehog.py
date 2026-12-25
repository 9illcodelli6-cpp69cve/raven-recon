"""Offline importer for TruffleHog (v3) secret-scan output.

The researcher ran TruffleHog (``trufflehog ... --json``) over a repository,
filesystem tree or other source they were authorised to review and saved the
result. This importer reads that saved document and turns each detector finding
into a *candidate for manual verification*, in the same shape
:mod:`raven.importers.scanner_reports` uses and that
:mod:`raven.importers.gitleaks` returns: a plain dict with a factual title, a
neutral review priority, a confidence, the source location
(``file:line`` / repository / url), redacted evidence and
``status: "unverified"``. **Signals are review priorities, never verdicts.** A
TruffleHog match is a lead to verify by hand, never a finding, and never proof
that a live credential is exposed.

This is a *secret-scan* finding importer, distinct from (and a different tool and
format than) the gitleaks secret-scan importer (:mod:`raven.importers.gitleaks`),
the SAST importer (:mod:`raven.importers.semgrep`) and the web importer
(:mod:`raven.importers.nuclei_output`). Like gitleaks it is modelled on
:func:`scanner_reports.import_sarif`'s code-location handling (each location is a
source position, never a scoped web request) and reuses that module's helpers.

What it handles, from TruffleHog v3 JSON output, in EITHER form:

* a JSON *array* of findings, or
* JSONL — one JSON object per line (blank lines skipped).

Each finding's ``DetectorName`` (e.g. ``"AWS"``, ``"Github"``) becomes the rule,
``Verified`` becomes a neutral note, ``DecoderName`` a neutral detail, and
``SourceMetadata.Data`` (``Git`` ``{file,line,commit,repository}`` /
``Filesystem`` ``{file,line}`` / ``Github``/url) the location.

Safety, by design (beyond the shared importer rules):

* Nothing is run, fetched, written or sent; TruffleHog is never invoked. Only the
  text or already-parsed object handed in is transformed. JSON is parsed with the
  standard library and nothing else.
* The ``Raw`` and ``RawV2`` fields hold the ACTUAL captured secret. They are
  NEVER emitted — not in any lead, title, evidence, note or serialized dump. The
  candidate records only that a secret-shaped match was found at the location,
  its detector, and a length-only masked preview produced by the base
  :func:`redact` helper (which reveals no content).
* TruffleHog's ``Verified`` flag is carried as a neutral note
  ("detector reported this as verified" / "unverified by detector"), never as a
  severity or a verdict.
* Every field is bounded; a finding past the cap is dropped and the result is
  marked truncated. A malformed document raises
  :class:`raven.importers.base.ImportError_`; a malformed record inside an
  otherwise valid document is skipped with a reason, never raised.
"""
from __future__ import annotations

import json
from typing import Any

from .base import ImportError_
from .scanner_reports import (
    MAX_EVIDENCE_CHARS,
    STATUS_UNVERIFIED,
    VERIFY_NOTE,
    ScannerImport,
    _block,
    _candidate,
    _Collector,
    _dict,
    _int,
    _line,
    _safe_title,
    _scalar,
    _show_url,
    _text,
    _text_of,
    clip,
    redact,
)

__all__ = [
    "TOOL",
    "FORMAT_ARRAY",
    "FORMAT_JSONL",
    "FORMATS",
    "STATUS_UNVERIFIED",
    "VERIFY_NOTE",
    "REVIEW_SEVERITY",
    "REVIEW_PRIORITY",
    "DEFAULT_CONFIDENCE",
    "VERIFIED_NOTE",
    "UNVERIFIED_NOTE",
    "EVIDENCE_NOTE",
    "MAX_FINDINGS",
    "ScannerImport",
    "import_trufflehog",
]

TOOL = "trufflehog"
FORMAT_ARRAY = "trufflehog-json"
FORMAT_JSONL = "trufflehog-jsonl"
FORMATS = (FORMAT_ARRAY, FORMAT_JSONL)

# TruffleHog assigns no severity of its own, so every candidate gets the same
# neutral review priority. A review priority is a place in a human's queue, never
# a statement that a live credential is exposed.
REVIEW_SEVERITY = "medium"
REVIEW_PRIORITY = "review"

# A secret-scan match is a lead to verify; the certainty of the observation sits
# at one neutral value, well below a conclusion.
DEFAULT_CONFIDENCE = 0.4

# The ``Verified`` flag, carried as a neutral note (never a verdict or severity).
VERIFIED_NOTE = "detector reported this as verified"
UNVERIFIED_NOTE = "unverified by detector"

# Evidence never carries the captured secret, only this neutral note (plus a
# length-only masked preview from the base redaction helper).
EVIDENCE_NOTE = "secret-shaped match redacted; verify at the source location"

MAX_FINDINGS = 50_000


# --------------------------------------------------------------------------- #
# Loading: a JSON array, a single JSON object, or JSONL (one object per line)
# --------------------------------------------------------------------------- #

_UNSET = object()


def _parse(data: Any) -> tuple[list, str]:
    """Return ``(findings, format)`` from an array/object or str/bytes document.

    Accepts a JSON array of findings or JSONL (one object per line). A single
    parsed object, or a document that is one JSON object, is treated as one
    finding. Malformed input raises :class:`ImportError_`.
    """
    if isinstance(data, list):
        return data[: MAX_FINDINGS + 1], FORMAT_ARRAY
    if isinstance(data, dict):
        return [data], FORMAT_ARRAY
    if not isinstance(data, (str, bytes, bytearray)):
        raise ImportError_(
            "expected trufflehog output as str, bytes or a parsed JSON array"
        )

    text = _text_of(data)               # bounds size; raises when empty/oversized
    stripped = text.lstrip()
    if stripped[:1] == "[":
        doc = _loads(text)
        if not isinstance(doc, list):
            raise ImportError_(
                "not a trufflehog report (expected a JSON array of findings)"
            )
        return doc[: MAX_FINDINGS + 1], FORMAT_ARRAY

    # A whole-document JSON object (pretty-printed single finding), or a scalar.
    try:
        doc = json.loads(text)
    except ValueError:
        doc = _UNSET
    if doc is not _UNSET:
        if isinstance(doc, dict):
            return [doc], FORMAT_ARRAY
        if isinstance(doc, list):
            return doc[: MAX_FINDINGS + 1], FORMAT_ARRAY
        raise ImportError_(
            "not a trufflehog report (expected JSON objects, an array or JSONL)"
        )

    # JSONL: one JSON object per line; blank lines are skipped.
    findings: list = []
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            findings.append(json.loads(line))
        except ValueError as exc:
            raise ImportError_(f"malformed JSONL line: {str(exc)[:200]}") from None
        if len(findings) > MAX_FINDINGS:
            break
    if not findings:
        raise ImportError_("not a trufflehog report (no JSON array, object or JSONL)")
    return findings, FORMAT_JSONL


def _loads(text: str) -> Any:
    try:
        return json.loads(text)
    except ValueError as exc:               # malformed JSON is reported, never raised raw
        raise ImportError_(f"malformed JSON: {str(exc)[:200]}") from None


# --------------------------------------------------------------------------- #
# SourceMetadata -> location, repository, url, commit
# --------------------------------------------------------------------------- #

def _source(finding: dict) -> dict:
    """Best-effort source fields from ``SourceMetadata.Data`` (any source type)."""
    data = _dict(_dict(finding.get("SourceMetadata")).get("Data"))
    src_type = ""
    src: dict = {}
    for key, value in data.items():
        if isinstance(value, dict) and value:
            src_type = _line(key, 40)
            src = value
            break

    file = _line(_text(src.get("file")), 500)
    line_no = _int(src.get("line"), 1)
    repository = _line(_text(src.get("repository")), 500)
    link = _text(src.get("link")) or _text(src.get("url"))
    url = _show_url(link) if link[:8].lower().startswith(("http://", "https")) else _line(link, 500)
    commit = _line(src.get("commit"), 64)

    if file:
        location = f"{file}:{line_no}" if line_no else file
    elif url:
        location = url
    elif repository:
        location = repository
    else:
        location = ""

    return {
        "type": src_type,
        "location": location,
        "repository": repository,
        "url": url,
        "commit": commit,
    }


# --------------------------------------------------------------------------- #
# One finding -> one candidate
# --------------------------------------------------------------------------- #

def _verified_note(value: Any):
    """A neutral note from the ``Verified`` flag; ``None`` when absent/unknown."""
    if value is True:
        return VERIFIED_NOTE
    if value is False:
        return UNVERIFIED_NOTE
    return None


def _trufflehog_finding(c: _Collector, finding: Any) -> None:
    if not isinstance(finding, dict):
        c.skip("finding", "finding is not an object")
        return
    detector = _line(finding.get("DetectorName"), 200)
    source = _source(finding)
    location = source["location"]
    if not detector:
        c.skip(f"finding at {location}" if location else "finding", "no DetectorName")
        return

    # The captured secret. It is NEVER emitted; only its masked length is shown
    # (base redact() with keep=0 reveals no content, only "…[redacted N chars]").
    # RawV2 is the fuller captured value; fall back to Raw.
    secret = _scalar(finding.get("RawV2"))
    if not secret.strip():
        secret = _scalar(finding.get("Raw"))
    preview = redact(secret, keep=0) if secret.strip() else ""
    evidence = EVIDENCE_NOTE + (f" ({preview})" if preview else "")

    verified = finding.get("Verified")
    verified_flag = verified if isinstance(verified, bool) else None

    issue = _candidate(
        "trufflehog", title=_safe_title(detector),
        fallback=source["repository"] or location, label="TruffleHog",
        severity=REVIEW_SEVERITY, tool_severity="",
        confidence=DEFAULT_CONFIDENCE,
        location=location,
        description=_block(finding.get("DetectorDescription")),
        evidence=clip(evidence, MAX_EVIDENCE_CHARS),
        rule_id=detector,
        extra={
            "review_priority": REVIEW_PRIORITY,
            "secret_redacted": True,
            "verified": verified_flag,
            "detector_verified_note": _verified_note(verified),
            "decoder": _line(finding.get("DecoderName"), 60),
            "source_type": source["type"],
            "repository": source["repository"],
            "source_link": source["url"],
            "commit": source["commit"],
        },
    )
    # Source locations are files/positions, not scoped web requests, so the scope
    # cannot be applied: every candidate is kept and a warning notes that.
    c.add(f"{detector} {location}", issue, scoped=False)


def import_trufflehog(text: Any, *, scope: Any = None) -> ScannerImport:
    """Import TruffleHog (v3) JSON / JSONL output.

    The document is either a JSON *array* of findings or JSONL (one JSON object
    per line, blank lines skipped). Each finding (``DetectorName``,
    ``DecoderName``, ``Verified``, ``SourceMetadata``, and the captured
    ``Raw``/``RawV2``) becomes one candidate in the :class:`ScannerImport` shape,
    located at ``file:line`` / repository / url. TruffleHog rates nothing, so
    every candidate gets the same neutral review priority (``medium``) and a
    single neutral confidence; ``Verified`` is carried only as a neutral note.

    The ``Raw`` and ``RawV2`` values are the actual captured secret and are NEVER
    emitted: the candidate records only that a secret-shaped match was found, a
    length-only masked preview, and the detector. A finding is an unverified
    lead, never a finding.

    Source locations are not scoped web requests, so ``scope`` cannot filter
    them: every candidate is kept and, when a ``scope`` is supplied, a warning
    notes it was not applied to the code locations. A malformed document, or one
    that is not TruffleHog JSON/JSONL, raises :class:`ImportError_`; a malformed
    record inside a valid document is skipped with a reason.
    """
    findings, fmt = _parse(text)

    c = _Collector(TOOL, fmt, scope)
    truncated = len(findings) > MAX_FINDINGS
    for finding in findings[:MAX_FINDINGS]:
        if c.full:
            break
        _trufflehog_finding(c, finding)
    if truncated and not c.full:
        c.result.truncated = True
        c.warn(f"finding limit of {MAX_FINDINGS} reached; remaining findings were not read")

    return c.finish(findings=min(len(findings), MAX_FINDINGS))
