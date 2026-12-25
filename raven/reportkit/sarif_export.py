"""Offline SARIF 2.1.0 exporter for a batch of RAVEN findings.

Purpose
    The researcher has a list of findings they captured against an authorised,
    in-scope target -- each a :meth:`Signal.to_dict` mapping (or a close
    structured finding dict with the same field names) -- and wants to hand them
    to another tool. This module serialises that list into a minimal, valid
    **SARIF 2.1.0** log (the Static Analysis Results Interchange Format) so the
    findings can be loaded by any SARIF-aware viewer, code-scanning dashboard or
    tracker.

    ``sarif_export`` builds a frozen :class:`SarifExport` with the SARIF log as a
    dict (``.sarif``), a compact JSON string of it (``.json``), and a
    ``.to_dict()`` summary. The log has ``version`` ``"2.1.0"``, a ``$schema``,
    one ``run`` whose ``tool.driver`` names the tool and lists one ``rule`` per
    distinct finding kind, and one ``result`` per finding (``ruleId`` = the
    finding kind, ``level`` mapped from the finding severity, ``message.text``
    from the title/evidence, and ``locations`` from the finding location when
    present).

Golden rule
    This is a FORMATTER, not an analyzer: it serialises what the researcher
    already has. It adds no finding, makes no verdict and changes no severity --
    signals are review priorities, never verdicts. Any text it adds of its own is
    neutral and structural; everything describing a finding is that finding's own
    field, echoed, clipped and (for URL userinfo) redacted.

Limits (read before relying on a result)
    * Pure text/data transform. Nothing is sent, fetched, run, compiled, opened
      or stored, and no clock or environment is read. Standard library ``json``
      plus ``raven.analyzers.base`` only.
    * It never invents a finding, a payload or an example string. Field text is
      the researcher's OWN captured input, clipped to a bound; the userinfo of a
      URL in a location is stripped before it is echoed.
    * Input is treated as hostile and bounded: the number of findings and the
      characters per field are capped; anything past a cap is dropped and
      recorded in ``notes`` with the ``truncated`` flag.
    * Junk input never raises: a finding that cannot be read is skipped, and a
      non-list input is wrapped as a single candidate. A missing kind falls back
      to a neutral default rule id; a missing/odd severity maps to ``"none"``.
    * The SARIF level mapping is a formatting convenience, not a judgement:
      high -> error, medium -> warning, low/info -> note, anything else -> none.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, List, Mapping, Optional, Tuple

from raven.analyzers.base import clip

__all__ = [
    "SOURCE",
    "SARIF_VERSION",
    "SCHEMA_URI",
    "DEFAULT_TOOL_NAME",
    "DEFAULT_RULE_ID",
    "SEVERITY_TO_LEVEL",
    "MAX_RESULTS",
    "MAX_RULES",
    "MAX_MESSAGE_CHARS",
    "MAX_LOCATION_CHARS",
    "MAX_RULEID_CHARS",
    "MAX_NAME_CHARS",
    "SarifExport",
    "sarif_export",
]

SOURCE = "sarif_export"

# --------------------------------------------------------------------------- constants
SARIF_VERSION = "2.1.0"
SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
DEFAULT_TOOL_NAME = "RAVEN Recon"
DEFAULT_RULE_ID = "raven.finding"        # used when a finding carries no kind

# How a finding severity maps to a SARIF result level. Anything not listed (a
# missing or unexpected severity) maps to "none"; this is a formatting choice,
# never a statement about the finding.
SEVERITY_TO_LEVEL = {
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}
_DEFAULT_LEVEL = "none"
_VALID_LEVELS = ("none", "note", "warning", "error")

# --------------------------------------------------------------------------- caps
MAX_RESULTS = 5_000              # results emitted; the rest are dropped and noted
MAX_RULES = 1_000               # distinct kinds turned into rules
MAX_MESSAGE_CHARS = 1_000       # characters of a result message echoed
MAX_LOCATION_CHARS = 1_000      # characters of a location uri echoed
MAX_RULEID_CHARS = 200          # characters of a ruleId / rule id echoed
MAX_NAME_CHARS = 200            # characters of the tool name echoed
_MAX_SCAN_ITEMS = MAX_RESULTS + 1
_MAX_FIELD_READ = 8_192         # characters of a raw field read before clipping

# Wording this formatter must never add of its own; it offers structure, not a verdict.
_BANNED = ("vulnerable", "exploitable")

_STATIC_NOTES = (
    "Formatter only: this serialises the findings you already have into SARIF 2.1.0. "
    "It sends, runs and stores nothing, and adds no finding and no judgement.",
    "A result level (error/warning/note/none) is a formatting map of the finding's "
    "severity, not a judgement about the finding.",
    "Field text is echoed from your findings, clipped; the userinfo of a URL location "
    "is stripped. Read the output before sharing it.",
)


# --------------------------------------------------------------------------- text helpers

def _text(value: Any, limit: int) -> str:
    """Bounded, printable, single-line text for ``value`` (never raises)."""
    try:
        raw = value
        if isinstance(raw, (bytes, bytearray)):
            raw = bytes(raw[:_MAX_FIELD_READ]).decode("utf-8", "replace")
        return clip(str(raw)[:_MAX_FIELD_READ], limit)
    except Exception:
        return ""


def _strip_userinfo(text: str) -> str:
    """Drop the ``user:pass@`` of a URL authority using plain string ops only.

    A location can be a URL the researcher captured; its userinfo may be a
    credential, so it is removed before the value is echoed. Only ``scheme://``
    style URLs are touched; any other string is returned unchanged.
    """
    marker = "://"
    i = text.find(marker)
    if i == -1:
        return text
    start = i + len(marker)
    end = len(text)
    for ch in "/?#":
        j = text.find(ch, start)
        if j != -1 and j < end:
            end = j
    authority = text[start:end]
    at = authority.rfind("@")
    if at == -1:
        return text
    return text[:start] + authority[at + 1:] + text[end:]


def _tool_name(value: Any) -> str:
    name = _text(value, MAX_NAME_CHARS).strip()
    return name or DEFAULT_TOOL_NAME


# --------------------------------------------------------------------------- input reading

def _as_list(findings: Any) -> Tuple[tuple, int]:
    """A bounded list of raw findings; returns ``(items, dropped)``.

    Accepts a list/tuple/set of findings, a single finding (mapping, string or an
    object with ``to_dict``), or junk (which yields an empty list).
    """
    if isinstance(findings, Mapping):
        raw: list = [findings]
    elif isinstance(findings, (str, bytes, bytearray)):
        raw = [findings]
    elif isinstance(findings, (set, frozenset)):
        raw = sorted(findings, key=repr)
    elif isinstance(findings, (list, tuple)):
        raw = list(findings)
    elif findings is None:
        raw = []
    elif hasattr(findings, "to_dict"):
        raw = [findings]
    else:
        raw = []
    raw = raw[:_MAX_SCAN_ITEMS]
    dropped = max(0, len(raw) - MAX_RESULTS)
    return tuple(raw[:MAX_RESULTS]), dropped


def _finding_data(item: Any) -> Optional[dict]:
    """Normalised field mapping for one finding, or ``None`` to skip it."""
    data: Optional[Mapping] = None
    if isinstance(item, Mapping):
        data = item
    elif isinstance(item, (str, bytes, bytearray)):
        return {"title": _text(item, MAX_MESSAGE_CHARS)}
    elif hasattr(item, "to_dict"):
        try:
            produced = item.to_dict()
        except Exception:
            produced = None
        if isinstance(produced, Mapping):
            data = produced
    if data is None:
        return None
    return dict(data)


def _first(data: Mapping, keys: Tuple[str, ...]) -> Any:
    for key in keys:
        if key in data and data[key] not in (None, ""):
            return data[key]
    return ""


# --------------------------------------------------------------------------- result type

@dataclass(frozen=True)
class SarifExport:
    """A SARIF 2.1.0 serialisation of a batch of findings.

    ``sarif`` is the SARIF log as a dict, ``json`` the compact JSON string of it
    (``json.loads(export.json) == export.sarif``), and ``to_dict()`` a summary
    that also carries both. Nothing here is a verdict: the export only reshapes
    the findings the researcher supplied.
    """

    tool_name: str = DEFAULT_TOOL_NAME
    version: str = SARIF_VERSION
    total: int = 0                      # findings read into results
    result_count: int = 0
    rule_count: int = 0
    truncated: bool = False
    notes: tuple = ()
    measured: dict = field(default_factory=dict)
    sarif: dict = field(default_factory=dict)
    json: str = ""

    def __str__(self) -> str:
        return self.json

    def to_dict(self) -> dict:
        return {
            "tool_name": self.tool_name,
            "version": self.version,
            "total": self.total,
            "result_count": self.result_count,
            "rule_count": self.rule_count,
            "truncated": self.truncated,
            "notes": list(self.notes),
            "measured": dict(self.measured),
            "sarif": self.sarif,
            "json": self.json,
        }


def _dedup(items: list, limit: int) -> tuple:
    seen: dict = {}
    for item in items:
        seen.setdefault(item, None)
    return tuple(list(seen)[:limit])


# --------------------------------------------------------------------------- public API

def sarif_export(findings: Any, *, tool_name: Any = DEFAULT_TOOL_NAME) -> SarifExport:
    """Serialise a batch of findings into a SARIF 2.1.0 log.

    ``findings`` is a list of findings, each a :meth:`Signal.to_dict` mapping (or
    a close structured finding dict using the same field names: ``kind``,
    ``title``, ``severity``, ``evidence``, ``location`` and so on), an object with
    a ``to_dict`` method, or a bare string (taken as a title). A single finding,
    or junk, is accepted too. ``tool_name`` names the SARIF driver. This never
    raises.

    Returns a :class:`SarifExport`. The SARIF log lists one rule per distinct
    finding kind and one result per finding, with ``ruleId`` = the kind, a level
    mapped from the severity, a message from the title/evidence, and a location
    from the finding location when it has one. The exporter adds no finding and
    no verdict; it only reshapes what was supplied.
    """
    name = _tool_name(tool_name)
    raw_items, count_dropped = _as_list(findings)

    results: List[dict] = []
    rule_ids: List[str] = []            # distinct kinds, first-appearance order
    rule_index: dict = {}
    rule_title: dict = {}               # a representative title per kind
    ignored = 0
    field_clipped = False
    rules_capped = False

    for item in raw_items:
        data = _finding_data(item)
        if data is None:
            ignored += 1
            continue

        kind_raw = _first(data, ("kind", "ruleId", "rule", "id"))
        kind = _text(kind_raw, MAX_RULEID_CHARS).strip() or DEFAULT_RULE_ID

        title = _text(_first(data, ("title", "name", "summary")), MAX_MESSAGE_CHARS)
        evidence = _text(_first(data, ("evidence", "detail_text", "message")), MAX_MESSAGE_CHARS)
        severity = str(_first(data, ("severity", "level")) or "").strip().lower()
        analyzer = _text(_first(data, ("analyzer", "source")), MAX_RULEID_CHARS)
        location_raw = _text(_first(data, ("location", "uri", "path")), MAX_LOCATION_CHARS)
        location = _strip_userinfo(location_raw) if location_raw else ""

        try:
            if len(str(kind_raw)) > MAX_RULEID_CHARS or len(str(title)) >= MAX_MESSAGE_CHARS:
                field_clipped = True
        except Exception:
            pass

        # register the rule (deduped by kind, bounded)
        if kind not in rule_index:
            if len(rule_ids) < MAX_RULES:
                rule_index[kind] = len(rule_ids)
                rule_ids.append(kind)
                rule_title[kind] = title
            else:
                rules_capped = True
        if kind in rule_title and not rule_title[kind] and title:
            rule_title[kind] = title

        # message text: title, then evidence, never empty
        parts = [p for p in (title, evidence) if p]
        if len(parts) == 2 and parts[0] == parts[1]:
            parts = parts[:1]
        message_text = clip(" | ".join(parts), MAX_MESSAGE_CHARS) or "(no description)"

        result: dict = {
            "ruleId": kind,
            "level": SEVERITY_TO_LEVEL.get(severity, _DEFAULT_LEVEL),
            "message": {"text": message_text},
        }
        if kind in rule_index:
            result["ruleIndex"] = rule_index[kind]
        if location:
            result["locations"] = [{
                "physicalLocation": {"artifactLocation": {"uri": location}},
            }]

        properties: dict = {}
        if severity:
            properties["severity"] = severity
        if analyzer:
            properties["analyzer"] = analyzer
        if properties:
            result["properties"] = properties

        results.append(result)

    rule_ids = list(_dedup(rule_ids, MAX_RULES))
    rules = [
        {
            "id": kind,
            "name": kind,
            "shortDescription": {"text": clip(rule_title.get(kind) or kind, MAX_MESSAGE_CHARS)},
        }
        for kind in rule_ids
    ]

    driver: dict = {"name": name, "version": SARIF_VERSION, "rules": rules}
    run: dict = {"tool": {"driver": driver}, "results": results}
    sarif: dict = {
        "version": SARIF_VERSION,
        "$schema": SCHEMA_URI,
        "runs": [run],
    }

    try:
        json_text = json.dumps(sarif, ensure_ascii=False, separators=(",", ":"))
    except Exception:
        # Should not happen with the bounded, string-only content above, but a
        # formatter never raises: fall back to an ascii-safe dump.
        json_text = json.dumps(sarif, ensure_ascii=True, separators=(",", ":"))

    truncated = bool(count_dropped) or ignored > 0 or field_clipped or rules_capped

    notes: List[str] = []
    if count_dropped:
        notes.append(f"More than {MAX_RESULTS} findings were supplied; the rest were dropped.")
    if ignored:
        notes.append(f"{ignored} input item(s) could not be read as a finding and were skipped.")
    if rules_capped:
        notes.append(f"More than {MAX_RULES} distinct kinds were seen; extra kinds have no rule entry.")
    if field_clipped:
        notes.append("Some field text was longer than its cap and was clipped.")
    if not results:
        notes.append("No findings were serialised; the SARIF log has an empty results list.")
    notes.extend(_STATIC_NOTES)

    measured = {
        "findings_in": len(raw_items),
        "results": len(results),
        "rules": len(rule_ids),
        "skipped": ignored,
        "characters": len(json_text),
    }

    return SarifExport(
        tool_name=name,
        version=SARIF_VERSION,
        total=len(results),
        result_count=len(results),
        rule_count=len(rule_ids),
        truncated=truncated,
        notes=tuple(notes),
        measured=measured,
        sarif=sarif,
        json=json_text,
    )
