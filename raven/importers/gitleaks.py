"""Offline importer for gitleaks' JSON report.

The researcher ran gitleaks (``gitleaks detect --report-format json``) over a
repository they were authorised to review and saved the result. This importer
reads that saved document and turns each secret-scan finding into a *candidate
for manual verification*, in the same shape :mod:`raven.importers.scanner_reports`
uses and that :mod:`raven.importers.semgrep` returns: a plain dict with a
factual title, a neutral review priority, a confidence, the ``file:line`` source
location, redacted evidence and ``status: "unverified"``. **Signals are review
priorities, never verdicts.** A gitleaks match is a lead to verify by hand, never
a finding, and never proof that a live credential is exposed.

This is a *secret-scan source-code* finding importer, distinct from the SAST
importer (:mod:`raven.importers.semgrep`) and the web importer
(:mod:`raven.importers.nuclei_output`). Like semgrep it is modelled on
:func:`scanner_reports.import_sarif`'s code-location handling (each location is a
``file:line`` position, never a web URL) and reuses that module's helpers.

What it handles, from the native ``gitleaks detect --report-format json``
document (a JSON *array* of findings):

* each finding's ``RuleID``, ``Description``, ``File``, ``StartLine``/``EndLine``,
  ``Commit``, ``Date``, ``Tags`` and ``Entropy``.
* Each finding becomes one candidate located at ``File:StartLine``.

Safety, by design (beyond the shared importer rules):

* Nothing is run, fetched, written or sent; gitleaks is never invoked. Only the
  text or already-parsed array handed in is transformed. JSON is parsed with the
  standard library and nothing else.
* The ``Secret`` and ``Match`` fields hold the ACTUAL captured secret. They are
  NEVER emitted — not in any lead, title, evidence, note or serialized dump. The
  candidate records only that a secret-shaped match was found at the location,
  its rule, and a length-only masked preview produced by the base
  :func:`redact` helper (which reveals no content).
* ``Author`` and ``Email`` are personal data: the candidate records their
  *presence* (a boolean), never the raw name or address.
* gitleaks does not rate its findings, so a single neutral review priority
  (``medium``) and a single neutral confidence are used for every candidate; the
  entropy is carried only as a neutral number.
* Every field is bounded; a finding past the cap is dropped and the result is
  marked truncated. A malformed JSON document, or one that is not a gitleaks
  array, raises :class:`raven.importers.base.ImportError_`; a malformed finding
  inside a valid array is skipped with a reason, never raised.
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
    _int,
    _line,
    _safe_title,
    _scalar,
    _text,
    _text_of,
    clip,
    redact,
)

__all__ = [
    "TOOL",
    "FORMATS",
    "STATUS_UNVERIFIED",
    "VERIFY_NOTE",
    "REVIEW_SEVERITY",
    "REVIEW_PRIORITY",
    "DEFAULT_CONFIDENCE",
    "MAX_FINDINGS",
    "MAX_TAGS",
    "ScannerImport",
    "import_gitleaks",
]

TOOL = "gitleaks"
FORMATS = ("gitleaks-json",)

# gitleaks assigns no severity of its own, so every candidate gets the same
# neutral review priority. A review priority is a place in a human's queue, never
# a statement that a live credential is exposed.
REVIEW_SEVERITY = "medium"
REVIEW_PRIORITY = "review"

# A secret-scan match is a lead to verify; the certainty of the observation sits
# at one neutral value, well below a conclusion.
DEFAULT_CONFIDENCE = 0.4

MAX_FINDINGS = 50_000
MAX_TAGS = 20

# Evidence never carries the captured secret, only this neutral note (plus a
# length-only masked preview from the base redaction helper).
EVIDENCE_NOTE = "secret-shaped match redacted; verify at the source location"


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def _entropy(value: Any):
    """A finite entropy number as gitleaks records it, or ``None``."""
    if isinstance(value, bool):
        return None
    if isinstance(value, str):
        text = value.strip()[:32]
        try:
            value = float(text)
        except ValueError:
            return None
    if isinstance(value, (int, float)):
        number = float(value)
        if number == number and number not in (float("inf"), float("-inf")):
            return round(number, 3)
    return None


def _tags(value: Any) -> list:
    """Distinct, bounded rule-tag labels (gitleaks stores a list or a string)."""
    if isinstance(value, list):
        candidates = value[:MAX_TAGS * 2]
    elif isinstance(value, (str, int, float)) and not isinstance(value, bool):
        candidates = [value]
    else:
        candidates = []
    out: list = []
    for item in candidates:
        label = _line(item, 60)
        if label and label not in out:
            out.append(label)
        if len(out) >= MAX_TAGS:
            break
    return out


# --------------------------------------------------------------------------- #
# Loading
# --------------------------------------------------------------------------- #

def _load_document(data: Any) -> Any:
    """A parsed document from an array/object, or from bounded str/bytes via json."""
    if isinstance(data, (list, dict)):
        return data
    if isinstance(data, (str, bytes, bytearray)):
        text = _text_of(data)               # bounds size; raises when empty/oversized
        try:
            return json.loads(text)
        except ValueError as exc:           # malformed JSON is reported, never raised raw
            raise ImportError_(f"malformed JSON: {str(exc)[:200]}") from None
    raise ImportError_("expected gitleaks output as str, bytes or a parsed JSON array")


# --------------------------------------------------------------------------- #
# One finding -> one candidate
# --------------------------------------------------------------------------- #

def _gitleaks_finding(c: _Collector, finding: Any) -> None:
    if not isinstance(finding, dict):
        c.skip("finding", "finding is not an object")
        return
    rule_id = _line(finding.get("RuleID"), 200)
    path = _line(_text(finding.get("File")), 500)
    if not rule_id:
        c.skip(f"finding in {path}" if path else "finding", "no RuleID")
        return

    start_line = _int(finding.get("StartLine"), 1)
    end_line = _int(finding.get("EndLine"), 1)
    location = path
    if path and start_line:
        location += f":{start_line}"

    # The captured secret. It is NEVER emitted; only its masked length is shown
    # (base redact() with keep=0 reveals no content, only "[redacted N chars]").
    secret = _scalar(finding.get("Secret"))
    preview = redact(secret, keep=0) if secret.strip() else ""
    evidence = EVIDENCE_NOTE + (f" ({preview})" if preview else "")

    # Author / Email are personal data: record presence, never the raw value.
    author_present = True if _scalar(finding.get("Author")).strip() else None
    email_present = True if _scalar(finding.get("Email")).strip() else None

    issue = _candidate(
        "gitleaks", title=_safe_title(rule_id), fallback=path, label="Gitleaks",
        severity=REVIEW_SEVERITY, tool_severity="",
        confidence=DEFAULT_CONFIDENCE,
        location=location,
        description=_block(finding.get("Description")),
        evidence=clip(evidence, MAX_EVIDENCE_CHARS),
        rule_id=rule_id,
        extra={
            "review_priority": REVIEW_PRIORITY,
            "secret_redacted": True,
            "entropy": _entropy(finding.get("Entropy")),
            "end_line": end_line,
            "commit": _line(finding.get("Commit"), 64),
            "date": _line(finding.get("Date"), 40),
            "tags": _tags(finding.get("Tags")),
            "author_present": author_present,
            "email_present": email_present,
        },
    )
    # Source locations are files, not URLs, so the scope cannot be applied.
    c.add(f"{rule_id} {location}", issue, scoped=False)


def import_gitleaks(text_or_obj: Any, *, scope: Any = None) -> ScannerImport:
    """Import gitleaks' ``--report-format json`` output.

    The document is a JSON *array* of findings; each entry (``RuleID``, ``File``,
    ``StartLine``/``EndLine``, ``Description``, ``Commit``, ``Date``, ``Tags``,
    ``Entropy`` and the captured ``Secret``/``Match``) becomes one candidate in
    the :class:`ScannerImport` shape, located at ``File:StartLine``. gitleaks
    rates nothing, so every candidate gets the same neutral review priority
    (``medium``) and a single neutral confidence.

    The ``Secret`` and ``Match`` values are the actual captured secret and are
    NEVER emitted: the candidate records only that a secret-shaped match was
    found, a length-only masked preview, and the rule. ``Author``/``Email`` are
    reduced to a presence flag. A finding is an unverified lead, never a finding.

    Source locations are files, so ``scope`` cannot filter them: every candidate
    is kept and, when a ``scope`` is supplied, a warning notes it was not applied
    to the code locations. A malformed JSON document, or one that is not a
    gitleaks array, raises :class:`ImportError_`; a malformed finding inside a
    valid array is skipped with a reason.
    """
    doc = _load_document(text_or_obj)
    if not isinstance(doc, list):
        raise ImportError_("not a gitleaks JSON report (expected a JSON array of findings)")

    c = _Collector(TOOL, FORMATS[0], scope)
    truncated = len(doc) > MAX_FINDINGS
    for finding in doc[:MAX_FINDINGS]:
        if c.full:
            break
        _gitleaks_finding(c, finding)
    if truncated and not c.full:
        c.result.truncated = True
        c.warn(f"finding limit of {MAX_FINDINGS} reached; remaining findings were not read")

    return c.finish(findings=min(len(doc), MAX_FINDINGS))
