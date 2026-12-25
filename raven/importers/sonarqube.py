"""Offline importer for SonarQube / SonarCloud ``api/issues/search`` JSON.

The researcher ran SonarQube (or SonarCloud) over source they were authorised to
review and saved the response of the ``api/issues/search`` endpoint. This
importer reads that saved document and turns each *security* issue into a
*candidate for manual verification*, in the same shape
:mod:`raven.importers.scanner_reports` uses and that
:mod:`raven.importers.semgrep` and :mod:`raven.importers.bandit` return: a plain
dict with a factual title, Sonar's severity mapped to RAVEN's
``info``/``low``/``medium``/``high`` review priority, a confidence, the
``file:line`` source location, redacted free text and ``status: "unverified"``.
**Signals are review priorities, never verdicts.** A Sonar issue is a lead to
verify by hand, never a finding.

This is a *source-code* finding importer: each location is a ``file:line``
position (like a SARIF code location or a Semgrep result), never a web URL, so
it is modelled on :func:`scanner_reports.import_semgrep_json`'s code-location
handling rather than on a web-scanner importer. It is distinct from Semgrep and
Bandit: Sonar's issues-search schema uses ``projectKey:path`` component keys, its
own severity ladder (``BLOCKER``/``CRITICAL``/``MAJOR``/``MINOR``/``INFO``) and a
``type`` field (``BUG``/``VULNERABILITY``/``CODE_SMELL``/``SECURITY_HOTSPOT``).
It reuses :mod:`scanner_reports`' helpers and reads Sonar's own JSON object,
never a SARIF export.

What it handles, from the saved ``api/issues/search`` object:

* a top-level object with an ``issues`` array (``paging``/``components`` and the
  other top-level keys are tolerated and ignored); each issue's ``key``,
  ``rule`` (e.g. ``java:S2076``), ``severity``, ``component`` (e.g.
  ``proj:src/main/File.java``), ``line``, ``message``, ``type``, ``effort`` and
  optionally ``tags``.
* Only issues whose ``type`` is ``VULNERABILITY`` or ``SECURITY_HOTSPOT`` are
  imported; ``BUG`` and ``CODE_SMELL`` are a linter's own concern, so they are
  ignored and counted in ``meta["ignored_types"]`` (this is a security tool, not
  a linter dump).
* Each imported issue becomes one candidate located at ``file:line``, with the
  ``projectKey:`` prefix stripped from ``component`` to a plain file path and
  ``rule`` as the rule id.

Limits, by design:

* Nothing is run, fetched, written or sent; Sonar is never called. Only the text
  or already-parsed object handed in is transformed. JSON is parsed with the
  standard library and nothing else.
* ``BLOCKER``/``CRITICAL`` map to ``high``, ``MAJOR`` to ``medium``, ``MINOR`` to
  ``low`` and ``INFO`` to ``info`` -- a review priority for a human, never a
  verdict; the original string stays in ``tool_severity``. An unknown severity
  falls back to ``info``. Sonar's issues-search gives no per-issue certainty, so
  every candidate carries a single neutral confidence; a tool's output is a lead.
* The ``type`` value (kept in ``extra`` as echoed data) and the ``tags`` are
  carried as neutral notes; no claim is drawn from them.
* Source locations are files, not URLs, so ``scope`` cannot filter them: every
  candidate is kept and, when a ``scope`` is supplied, a warning records that it
  was not applied to the code locations.
* Free text (``message``) is the researcher's OWN captured data, with
  credential-shaped fragments redacted by the base helpers and clipped; no
  crafted string is ever invented or emitted.
* Every field is bounded; an issue past the issue cap is dropped and the result
  is marked truncated. A malformed document, or one that is not an issues-search
  response, raises :class:`raven.importers.base.ImportError_`; a malformed issue
  inside a valid document is skipped with a reason, never raised.
"""
from __future__ import annotations

import json
from typing import Any

from .base import ImportError_
from .scanner_reports import (
    STATUS_UNVERIFIED,
    VERIFY_NOTE,
    ScannerImport,
    _Collector,
    _block,
    _candidate,
    _int,
    _items,
    _line,
    _safe_title,
    _scalar,
    _text,
    _text_of,
)

__all__ = [
    "TOOL",
    "FORMATS",
    "STATUS_UNVERIFIED",
    "VERIFY_NOTE",
    "DEFAULT_CONFIDENCE",
    "IMPORTED_TYPES",
    "MAX_RESULTS",
    "MAX_TAGS",
    "ScannerImport",
    "import_sonarqube",
]

TOOL = "sonarqube"
FORMATS = ("sonarqube-issues-json",)

# Sonar severity ladder -> RAVEN review priority. A review priority is a place in
# a human's queue, never a statement that anything is confirmed.
_SONAR_SEVERITY = {
    "BLOCKER": "high",
    "CRITICAL": "high",
    "MAJOR": "medium",
    "MINOR": "low",
    "INFO": "info",
}

# Only security-relevant issue types are imported; the rest are a linter's own
# concern and are counted, not turned into leads.
IMPORTED_TYPES = frozenset({"VULNERABILITY", "SECURITY_HOTSPOT"})

# Sonar's issues-search response carries no per-issue certainty. A match is a
# lead to verify, so the certainty of the observation sits at one neutral value.
DEFAULT_CONFIDENCE = 0.4

MAX_RESULTS = 50_000
MAX_TAGS = 20


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def _file_path(component: Any, project: Any) -> str:
    """The file path from a Sonar component key, with the project prefix stripped.

    A component key is ``<projectKey>:<path>``. When the issue's own ``project``
    field is known it is stripped exactly (so a Maven-style ``group:artifact``
    project key survives); otherwise the text up to the first ``:`` is dropped.
    A component with no ``:`` is a project- or directory-level key with no file.
    """
    text = _text(component, 600).strip()
    if not text:
        return ""
    key = _text(project, 400).strip()
    if key and text.startswith(key + ":"):
        return _line(text[len(key) + 1:], 500)
    _project, sep, path = text.partition(":")
    return _line(path, 500) if sep else ""


def _tags(value: Any) -> list:
    """Distinct, bounded tag labels (Sonar stores a list of strings)."""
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
    """A parsed document from an object, or from bounded str/bytes via stdlib json."""
    if isinstance(data, dict):
        return data
    if isinstance(data, (str, bytes, bytearray)):
        text = _text_of(data)               # bounds size; raises when empty/oversized
        try:
            return json.loads(text)
        except ValueError as exc:           # malformed JSON is reported, never raised raw
            raise ImportError_(f"malformed JSON: {str(exc)[:200]}") from None
    raise ImportError_("expected SonarQube output as str, bytes or a parsed JSON object")


# --------------------------------------------------------------------------- #
# One issue -> one candidate
# --------------------------------------------------------------------------- #

def _sonarqube_issue(c: _Collector, result: Any, ignored: dict) -> None:
    if not isinstance(result, dict):
        c.skip("issue", "issue is not an object")
        return
    type_value = _scalar(result.get("type"), 40).strip().upper()
    if type_value not in IMPORTED_TYPES:
        # BUG / CODE_SMELL (and anything unknown) are a linter's concern: count,
        # do not turn into a security review lead.
        ignored[type_value or "UNKNOWN"] = ignored.get(type_value or "UNKNOWN", 0) + 1
        return

    rule = _line(result.get("rule"), 200)
    path = _file_path(result.get("component"), result.get("project"))
    if not rule:
        c.skip(f"issue in {path}" if path else "issue", "no rule")
        return

    line = _int(result.get("line"), 1)
    location = path
    if path and line:
        location += f":{line}"

    severity = _scalar(result.get("severity"), 20).strip().upper()
    raw_message = _scalar(result.get("message"), 400)
    name = f"{rule}: {raw_message}" if raw_message else rule

    issue = _candidate(
        "sonarqube", label="SonarQube", title=_safe_title(name), fallback=rule,
        severity=_SONAR_SEVERITY.get(severity, "info"),
        tool_severity=_line(severity, 20),
        confidence=DEFAULT_CONFIDENCE,
        location=location,
        description=_block(result.get("message")),
        rule_id=rule,
        extra={
            "type": type_value,                 # echoed Sonar data, not a claim
            "tags": _tags(result.get("tags")),
            "effort": _line(result.get("effort"), 40),
            "issue_key": _line(result.get("key"), 80),
        },
    )
    # Source locations are files, not URLs, so the scope cannot be applied to them.
    c.add(f"{rule} {location}", issue, scoped=False)


def import_sonarqube(text_or_obj: Any, *, scope: Any = None) -> ScannerImport:
    """Import a saved SonarQube / SonarCloud ``api/issues/search`` response.

    Each ``issues[]`` entry whose ``type`` is ``VULNERABILITY`` or
    ``SECURITY_HOTSPOT`` becomes one candidate in the :class:`ScannerImport`
    shape, located at ``file:line`` (the ``projectKey:`` prefix stripped from
    ``component`` to a file path) with ``rule`` as the rule id and
    ``rule: message`` as the title. ``BLOCKER``/``CRITICAL`` map to ``high``,
    ``MAJOR`` to ``medium``, ``MINOR`` to ``low`` and ``INFO`` to ``info`` (an
    unknown severity falls back to ``info``); the certainty is a single neutral
    value. ``BUG`` and ``CODE_SMELL`` issues are ignored and counted in
    ``meta["ignored_types"]``. The ``type`` value and ``tags`` are carried as
    neutral notes. A result is an unverified lead, never a finding.

    Source locations are files, so ``scope`` cannot filter them: every candidate
    is kept and, when a ``scope`` is supplied, a warning notes it was not applied
    to the code locations. A malformed JSON document, or one that is not an
    issues-search response, raises :class:`ImportError_`; a malformed issue
    inside a valid document is skipped with a reason.
    """
    doc = _load_document(text_or_obj)
    if not isinstance(doc, dict) or not isinstance(doc.get("issues"), list):
        raise ImportError_("not a SonarQube issues-search report (no issues array)")

    c = _Collector(TOOL, FORMATS[0], scope)
    ignored: dict = {}
    issues = doc["issues"]
    truncated = len(issues) > MAX_RESULTS
    for result in issues[:MAX_RESULTS]:
        if c.full:
            break
        _sonarqube_issue(c, result, ignored)
    if truncated and not c.full:
        c.result.truncated = True
        c.warn(f"issue limit of {MAX_RESULTS} reached; remaining issues were not read")

    return c.finish(
        issues_read=min(len(issues), MAX_RESULTS),
        ignored_types=dict(sorted(ignored.items())),
    )
