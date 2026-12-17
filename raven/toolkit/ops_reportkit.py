"""Toolkit operations for ``raven.reportkit``: score, label, draft, self-check, export, track.

Purpose
    Thin wrappers that put the report helpers behind the toolkit registry so the
    local API, the CLI, the web panel and the agent tools call them the same way.
    They help a researcher work on their OWN candidate findings and reports:
    explain a CVSS vector, look up a weakness label, render a draft, run a
    self-triage of the draft, export findings to an interchange format and keep
    a history of reports that were submitted by hand.

Limits
    * Nothing here submits a report, posts anywhere or contacts a platform. A
      draft is returned as text or data for the researcher to read, edit and
      send personally.
    * ``export`` operations return the document as text inside the result. They
      never write a file; the suggested file name is only a label.
    * ``tracker`` operations work on tracker data passed in as a parameter and
      return the updated data. They store nothing: the caller keeps the result.
    * No operation reads or writes files, opens sockets, starts processes or
      reads the environment. Parameters are data, never paths.
    * Scope: only the self-triage operation looks at scope. The workspace scope
      (``ctx.scope``) is used when one is active; a list in the request is then
      ignored, so a request can never widen what counts as in scope.
    * Time: tracker operations use ``ctx.now`` when it is set and fall back to
      the ``now`` parameter. The clock is never read.
    * Results are review aids. A score, a label, a quality rating or a readiness
      level describes the write-up, never whether a target is affected.

Workarounds for the wrapped modules (the modules themselves are not changed)
    * ``templates.render`` prints a malformed ``cvss_vector`` back as given, so a
      vector that does not parse is passed through ``export.redact_text`` first.
    * ``export`` does not redact ``rule_id``/``kind``/``analyzer``, the keys of
      nested mappings (``detail``, evidence rows), the document title or the base
      of the suggested file name, and echoes an unknown CSV column in its error;
      the wrapper redacts those fields and validates the columns itself.
"""
from __future__ import annotations

import json
import math
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Tuple

from raven import toolkit as _tk
from raven.reportkit import cvss as _cvss
from raven.reportkit import export as _export
from raven.reportkit import taxonomy as _taxonomy
from raven.reportkit import templates as _templates
from raven.reportkit import tracker as _tracker
from raven.reportkit import triage_check as _triage
from raven.scope import Scope as _Scope

__all__ = ["operations"]

_GROUP = "reportkit"

# Caps enforced here because the registry bounds only string-like parameters.
_MAX_JSON_DEPTH = 12
_MAX_RESULT_CHARS = 1_500_000        # below the registry's output limit, so nothing is cut silently
_MAX_REPORT_CHARS = 600_000          # one report draft (templates, triage)
_MAX_CONTEXT_CHARS = 200_000         # program context for the self-triage
_MAX_FINDING_CHARS = 200_000         # one finding for label suggestions
_MAX_ITEMS_CHARS = 2_000_000         # all export items together
_MAX_EXPORT_ITEMS = 5_000
_MAX_TRACKER_CHARS = 1_000_000       # tracker data passed in
_MAX_EVENT_CHARS = 20_000
_MAX_NEW_REPORT_CHARS = 200_000
_MAX_ATTENTION = 200
_MAX_SMALL_OBJECT_CHARS = 8_000      # metrics, traits, thresholds, state map
_YEAR_3000 = 32_503_680_000          # epoch seconds; the tracker rejects later years

_NOT_SUBMITTED = "Draft only: nothing was submitted, posted or sent. Review it and submit by hand."
_NOT_SAVED = ("Nothing was saved or sent. The returned tracker data is the only copy of the change; "
              "store it yourself.")
_NOT_WRITTEN = "No file was written. Save the content yourself after reading it."

# Too short to hold any credential shape the exporter's redaction recognises.
_PLAIN_KEY_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,11}$")
_CWE_RE = re.compile(r"^\s{0,8}(?:cwe[-_ ]?)?([0-9]{1,7})\s{0,8}$", re.IGNORECASE)
_FAMILIES: Tuple[str, ...] = ("top10-2021", "api-2023", "mobile-2024")
_DRAFT_KINDS: Tuple[str, ...] = ("status", "severity", "reassessment")
_GROUP_BY: Tuple[str, ...] = ("severity", "status", "rule", "asset", "none")


# --------------------------------------------------------------------------- shared helpers

def _fail(message: str, code: str = "invalid_input") -> None:
    raise _tk.ToolkitError(message, code)


def _check_json(value: Any, name: str, max_chars: int) -> None:
    """Bound the size and nesting of a parsed JSON parameter without recursion."""
    budget = max_chars
    stack: List[Tuple[Any, int]] = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        if depth > _MAX_JSON_DEPTH:
            _fail(f"parameter '{name}' is nested too deeply", "too_large")
        if isinstance(item, str):
            budget -= len(item) + 2
        elif isinstance(item, Mapping):
            budget -= 2
            for key, child in item.items():
                budget -= len(str(key)) + 4
                stack.append((child, depth + 1))
        elif isinstance(item, (list, tuple)):
            budget -= 2 + len(item)
            if budget >= 0:
                stack.extend((child, depth + 1) for child in item)
        else:
            budget -= 8
        if budget < 0:
            _fail(f"parameter '{name}' is too large (limit {max_chars} characters)", "too_large")


def _object(value: Any, name: str, max_chars: int) -> Dict[str, Any]:
    if not isinstance(value, Mapping):
        _fail(f"parameter '{name}' must be a JSON object")
    _check_json(value, name, max_chars)
    return dict(value)


def _optional_object(value: Any, name: str, max_chars: int) -> Optional[Dict[str, Any]]:
    return None if value is None else _object(value, name, max_chars)


def _fit(result: Any, what: str) -> Any:
    """Refuse a result the registry would have to cut; a cut document is worse than an error."""
    plain = _tk.to_jsonable(result)
    try:
        size = len(json.dumps(plain, ensure_ascii=False))
    except (TypeError, ValueError):
        return result        # the registry reports a value that is not JSON-safe
    if size > _MAX_RESULT_CHARS:
        _fail(f"{what} is too large to return in one result (limit {_MAX_RESULT_CHARS} characters); "
              "split the input", "too_large")
    return plain


def _clock(params: Mapping, ctx: Any) -> Any:
    """``ctx.now`` (epoch seconds) when it is usable, else the ``now`` parameter, else ``None``."""
    stamp = getattr(ctx, "now", None)
    if (isinstance(stamp, (int, float)) and not isinstance(stamp, bool)
            and math.isfinite(stamp) and 0 <= stamp < _YEAR_3000):
        return datetime.fromtimestamp(int(stamp), tz=timezone.utc)
    text = params.get("now")
    if isinstance(text, str) and text.strip():
        return text.strip()
    return None


# --------------------------------------------------------------------------- cvss

def _cvss_result(vector: Any) -> Dict[str, Any]:
    parsed = _cvss.parse_vector(vector)
    out: Dict[str, Any] = parsed.to_dict()
    out["explained"] = [
        {"metric": metric, "value": value, "explanation": explanation}
        for metric, value, explanation in _cvss.describe(parsed)
    ]
    if parsed.version == "4.0":
        out["scored"] = False
        out["scores"] = None
        out["note"] = ("CVSS v4.0 vectors are validated and explained only; numeric v4.0 scoring "
                       "is not implemented offline.")
    else:
        out["scored"] = True
        out["scores"] = _cvss.score(parsed).to_dict()
        out["note"] = ("A score is a communication aid for the severity line of a report, "
                       "not a verdict about a target.")
    return out


def _run_cvss_score(params: Dict[str, Any], ctx: Any) -> Any:
    return _cvss_result(params["vector"])


def _run_cvss_build(params: Dict[str, Any], ctx: Any) -> Any:
    metrics = _object(params["metrics"], "metrics", _MAX_SMALL_OBJECT_CHARS)
    if len(metrics) > 64:
        _fail("parameter 'metrics' holds too many entries")
    named: Dict[str, Any] = {}
    for key, value in metrics.items():
        if not isinstance(key, str) or not key.strip():
            _fail("every metric name must be a non-empty string")
        if key == "version":
            _fail("'version' is a separate parameter, not a metric")
        if value is not None and not isinstance(value, str):
            _fail("every metric value must be a string such as \"N\" or \"network\"")
        named[key] = value
    vector = _cvss.build_vector(params["version"], **named)
    return _cvss_result(vector)


def _run_cvss_suggest(params: Dict[str, Any], ctx: Any) -> Any:
    traits = _object(params["traits"], "traits", _MAX_SMALL_OBJECT_CHARS)
    out = _cvss_result(_cvss.suggest_vector(traits))
    out["note"] = ("Starting point built from the traits you gave; review every metric before "
                   "it goes into a report.")
    return out


# --------------------------------------------------------------------------- taxonomy

def _cwe_brief(entry: Any) -> Dict[str, Any]:
    return {"cwe_id": entry.cwe_id, "name": entry.name}


def _run_taxonomy_search(params: Dict[str, Any], ctx: Any) -> Any:
    limit = params.get("limit")
    limit = 10 if limit is None else limit
    if not 1 <= limit <= _taxonomy.MAX_LIMIT:
        _fail(f"parameter 'limit' must be between 1 and {_taxonomy.MAX_LIMIT}")
    matches = [match.to_dict() for match in _taxonomy.search(params["text"], limit=limit)]
    return {
        "count": len(matches),
        "matches": matches,
        "note": ("Keyword suggestions from RAVEN's curated subset. Confirm the id and name on "
                 "cwe.mitre.org before a label goes into a report; SC-xx ids are RAVEN-local."),
    }


def _run_taxonomy_cwe(params: Dict[str, Any], ctx: Any) -> Any:
    found = _CWE_RE.match(params["cwe"])
    if not found or int(found.group(1)) <= 0:
        _fail("parameter 'cwe' must look like 79 or CWE-79")
    number = int(found.group(1))
    entry = _taxonomy.get_cwe(number)
    if entry is None:
        return {
            "found": False,
            "cwe_id": f"CWE-{number}",
            "note": "This id is not in RAVEN's curated subset; that says nothing about the CWE list itself.",
        }
    parents = [_taxonomy.get_cwe(parent) for parent in entry.parents]
    related = [_taxonomy.get_cwe(other) for other in entry.related]
    return {
        "found": True,
        "cwe": entry.to_dict(),
        "parents": [_cwe_brief(item) for item in parents if item is not None],
        "related": [_cwe_brief(item) for item in related if item is not None],
        "owasp_top10_2021": _taxonomy.owasp_for_cwe(number),
        "owasp_api_2023": _taxonomy.api_for_cwe(number),
        "owasp_mobile_2024": _taxonomy.mobile_for_cwe(number),
        "note": ("Transcribed offline. The Top 10 2021 mapping follows OWASP; the API and Mobile "
                 "mappings are RAVEN's nearest-class choices. Check the entry on cwe.mitre.org."),
    }


def _family_table(family: str) -> Tuple[Any, tuple]:
    if family == "api-2023":
        return _taxonomy.api_top10, _taxonomy.OWASP_API_TOP10_2023
    if family == "mobile-2024":
        return _taxonomy.mobile_top10, _taxonomy.OWASP_MOBILE_TOP10_2024
    return _taxonomy.owasp_top10, _taxonomy.OWASP_TOP10_2021


def _run_taxonomy_owasp(params: Dict[str, Any], ctx: Any) -> Any:
    family = params.get("family") or _FAMILIES[0]
    lookup, table = _family_table(family)
    wanted = (params.get("category") or "").strip()
    if not wanted:
        return {
            "family": family,
            "count": len(table),
            "categories": [{"id": item.id, "number": item.number, "title": item.title} for item in table],
        }
    category = lookup(int(wanted) if wanted.isascii() and wanted.isdigit() and len(wanted) <= 3 else wanted)
    if category is None:
        return {"family": family, "found": False,
                "note": "No category of this list matched the id, title or keyword."}
    if family == "top10-2021":
        entries = _taxonomy.cwes_for_owasp(category.id)
    else:
        looked_up = [_taxonomy.get_cwe(number) for number in category.cwe_ids]
        entries = [item for item in looked_up if item is not None]
    return {
        "family": family,
        "found": True,
        "category": category.to_dict(),
        "cwes": [_cwe_brief(item) for item in entries],
        "note": ("Only CWE ids present in RAVEN's curated subset are listed. For the API and Mobile "
                 "lists the CWE mapping is RAVEN's own, not an external standard."),
    }


def _run_taxonomy_label(params: Dict[str, Any], ctx: Any) -> Any:
    finding = _object(params["finding"], "finding", _MAX_FINDING_CHARS)
    out = dict(_taxonomy.label_finding(finding))
    out["note"] = "Keyword suggestion for the researcher to confirm; a label is not a verdict."
    return out


# --------------------------------------------------------------------------- templates

def _safe_vector(value: Any) -> str:
    """A CVSS vector field that cannot carry a credential into a rendered draft.

    ``templates.render`` shows a malformed vector back "as given". A vector that
    parses holds only metric codes and is kept; anything else is redacted first.
    """
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return ""
    text = " ".join(str(value)[:400].split())
    try:
        _cvss.parse_vector(text)
    except _cvss.CvssError:
        return _export.redact_text(text)[0]
    return text


def _report_data(value: Any) -> Dict[str, Any]:
    data = _object(value, "report", _MAX_REPORT_CHARS)
    if data.get("cvss_vector") not in (None, ""):
        data["cvss_vector"] = _safe_vector(data["cvss_vector"])
    return data


def _run_templates_render(params: Dict[str, Any], ctx: Any) -> Any:
    report = _templates.ReportInput.from_dict(_report_data(params["report"]))
    text = _templates.render(report, params.get("platform") or "generic",
                             fmt=params.get("format") or "markdown")
    if len(text) > _MAX_RESULT_CHARS:
        _fail("the rendered draft is too large to return; shorten the report", "too_large")
    return text


def _run_templates_quality(params: Dict[str, Any], ctx: Any) -> Any:
    report = _templates.ReportInput.from_dict(_report_data(params["report"]))
    out = dict(_templates.quality_score(report))
    # Titles are built from the report's own fields; mask anything credential-shaped in them.
    out["title_suggestions"] = [_export.redact_text(title)[0]
                                for title in _templates.title_suggestions(report)]
    out["note"] = ("Completeness of the write-up only. It says nothing about whether the finding "
                   "is valid, and nothing was submitted.")
    return out


def _run_templates_redact(params: Dict[str, Any], ctx: Any) -> Any:
    source = params["text"]
    text, labels = _templates.redact_evidence(source)
    return {
        "text": text,
        "redacted": list(labels),
        "input_truncated": len(source) > _templates.MAX_EVIDENCE_SCAN_CHARS,
        "note": ("Pattern-based redaction lowers the chance of leaking a credential; "
                 "read the text before it leaves your machine."),
    }


def _run_templates_platforms(params: Dict[str, Any], ctx: Any) -> Any:
    wanted = params.get("platform")
    ids = [wanted] if wanted else list(_templates.PLATFORM_IDS)
    return {
        "count": len(ids),
        "platforms": [_templates.PLATFORMS[platform_id].to_dict() for platform_id in ids],
        "backbone": list(_templates.BACKBONE),
        "formats": list(_templates.FORMATS),
        "note": "Form fields change over time; compare a draft with the live submission form.",
    }


# --------------------------------------------------------------------------- triage_check

def _run_triage(params: Dict[str, Any], ctx: Any) -> Any:
    report = _report_data(params["report"])
    context = _optional_object(params.get("context"), "context", _MAX_CONTEXT_CHARS) or {}
    workspace_scope = getattr(ctx, "scope", None)
    if isinstance(workspace_scope, _Scope):
        # The active workspace scope always wins; a list in the request cannot widen it.
        context["in_scope"] = workspace_scope
        scope_source = "workspace"
    elif context.get("in_scope"):
        scope_source = "request"
    else:
        scope_source = "none"
    result = _triage.triage(report, context)
    out = result.to_dict()
    out["advice"] = _triage.explain_outcome_risk(result)
    out["scope_source"] = scope_source
    out["note"] = ("Keyword heuristics about the draft, not a verdict about the finding or a "
                   "prediction of the program's decision. Nothing was submitted.")
    return out


def _run_triage_classes(params: Dict[str, Any], ctx: Any) -> Any:
    wanted = (params.get("class_id") or "").strip().lower()
    note = ("RAVEN's own summary of classes that programs often exclude. It is not any program's "
            "policy; the program's own text always wins.")
    if wanted:
        entry = _triage.get_excluded_class(wanted)
        if entry is None:
            _fail("unknown class id; run without class_id to list the known ids")
        return {"count": 1, "classes": [entry.to_dict()], "note": note}
    return {
        "count": len(_triage.EXCLUDED_CLASSES),
        "classes": [entry.to_dict() for entry in _triage.EXCLUDED_CLASSES],
        "note": note,
    }


# --------------------------------------------------------------------------- export

def _label_text(value: Any) -> Tuple[Any, int]:
    """Redacted form of a field the exporter itself leaves unredacted."""
    if value is None:
        return None, 0
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return "", 0
    return _export.redact_text(str(value)[:400])


def _scrub_keys(value: Any, memo: Dict[str, str], tally: List[int], depth: int = 0) -> Any:
    """Copy of nested item data whose mapping keys are redacted.

    The exporter redacts values; a key of ``detail`` or of an evidence row is
    copied as given, so a credential used as a key would survive without this.
    """
    if depth > _MAX_JSON_DEPTH:
        return None
    if isinstance(value, Mapping):
        out: Dict[str, Any] = {}
        for key, child in value.items():
            name = str(key)
            if name not in memo:
                if _PLAIN_KEY_RE.match(name):
                    memo[name] = name
                else:
                    memo[name], count = _export.redact_text(name[:400])
                    tally[0] += count
            out[memo[name]] = _scrub_keys(child, memo, tally, depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [_scrub_keys(child, memo, tally, depth + 1) for child in value]
    return value


def _export_items(value: Any) -> Tuple[List[Dict[str, Any]], int]:
    if isinstance(value, Mapping):
        value = [value]
    if not isinstance(value, (list, tuple)):
        _fail("parameter 'items' must be a JSON array of finding or signal objects")
    if len(value) > _MAX_EXPORT_ITEMS:
        _fail(f"parameter 'items' holds too many items (limit {_MAX_EXPORT_ITEMS})", "too_large")
    _check_json(value, "items", _MAX_ITEMS_CHARS)
    rows: List[Dict[str, Any]] = []
    memo: Dict[str, str] = {}
    tally = [0]
    for item in value:
        if not isinstance(item, Mapping):
            _fail("every item must be a JSON object")
        row: Dict[str, Any] = {}
        for key, child in item.items():
            if key in ("rule_id", "kind", "analyzer"):
                row[key], count = _label_text(child)
                tally[0] += count
            elif isinstance(child, (Mapping, list, tuple)):
                row[str(key)] = _scrub_keys(child, memo, tally, 1)
            else:
                row[str(key)] = child
        rows.append(row)
    return rows, tally[0]


def _run_export_render(params: Dict[str, Any], ctx: Any) -> Any:
    fmt = params["format"]
    rows, masked = _export_items(params["items"])
    options: Dict[str, Any] = {}
    title, title_masked = _export.redact_text((params.get("title") or "").strip())
    if title and fmt in ("markdown", "html"):
        options["title"] = title
    if fmt == "markdown" and params.get("group_by"):
        options["group_by"] = params["group_by"]
    columns = params.get("columns") or []
    if fmt == "csv" and columns:
        if any(column not in _export.CSV_COLUMNS for column in columns):
            _fail("unknown CSV column; choose from: " + ", ".join(_export.CSV_COLUMNS))
        options["columns"] = columns
    name, name_masked = _export.redact_text(params.get("name") or "raven-export")
    result = _export.export(rows, fmt, name=name, **options)
    if len(result.content) > _MAX_RESULT_CHARS:
        _fail(f"the export is too large to return in one result (limit {_MAX_RESULT_CHARS} "
              "characters); export fewer items at a time", "too_large")
    spec = _export.FORMATS[result.format]
    return _fit({
        "format": result.format,
        "media_type": result.media_type,
        "extension": spec.extension,
        "suggested_filename": result.filename,
        "encoding": result.encoding,
        "item_count": result.item_count,
        "redaction_count": result.redaction_count + masked + name_masked + title_masked,
        "content": result.content,
        "written": False,
        "note": _NOT_WRITTEN + " " + _export.REVIEW_NOTICE,
    }, "the export")


def _run_export_items(params: Dict[str, Any], ctx: Any) -> Any:
    rows, masked = _export_items(params["items"])
    items = _export.normalise_items(rows)
    return _fit({
        "item_count": len(items),
        "redaction_count": sum(item.redactions for item in items) + masked,
        "items": [item.to_dict() for item in items],
        "note": _export.REVIEW_NOTICE,
    }, "the item list")


def _run_export_redact(params: Dict[str, Any], ctx: Any) -> Any:
    text, count = _export.redact_text(params["text"], url=bool(params.get("url")))
    return {
        "text": text,
        "replacements": count,
        "note": ("Pattern-based: a secret without a recognisable shape or name is not found. "
                 "Read the text before it leaves your machine."),
    }


# --------------------------------------------------------------------------- tracker

def _tracker_reports(value: Any) -> List[Any]:
    """Reports from tracker data passed in: the tracker document or a bare list of reports."""
    if value is None:
        return []
    if isinstance(value, Mapping):
        document: Dict[str, Any] = dict(value)
    elif isinstance(value, (list, tuple)):
        document = {"version": _tracker.FORMAT_VERSION, "reports": list(value)}
    else:
        _fail("parameter 'tracker' must be the tracker JSON document or a list of report objects")
    _check_json(document, "tracker", _MAX_TRACKER_CHARS)
    # from_json validates strictly (unknown fields, types, order of events, repeated ids).
    return list(_tracker.from_json(json.dumps(document, ensure_ascii=False)))


def _tracker_document(reports: List[Any]) -> Dict[str, Any]:
    return json.loads(_tracker.to_json(reports))


def _find_report(reports: List[Any], report_id: Any, platform: Any) -> int:
    if not isinstance(report_id, str) or not report_id.strip():
        _fail("missing required parameter: report_id", "missing_parameter")
    # Normalise through the tracker so the comparison uses the stored spelling.
    probe = _tracker.TrackedReport(id=report_id, platform=platform or "")
    hits = [index for index, report in enumerate(reports)
            if report.id == probe.id and (not platform or report.platform == probe.platform)]
    if not hits:
        _fail("no report with this id in the tracker data")
    if len(hits) > 1:
        _fail("more than one report has this id; pass 'platform' to choose one")
    return hits[0]


def _run_tracker_update(params: Dict[str, Any], ctx: Any) -> Any:
    reports = _tracker_reports(params.get("tracker"))
    new_report = _optional_object(params.get("report"), "report", _MAX_NEW_REPORT_CHARS)
    event = _optional_object(params.get("event"), "event", _MAX_EVENT_CHARS)
    if new_report is None and event is None:
        _fail("give a 'report' to add, an 'event' to apply, or both", "missing_parameter")
    added = False
    if new_report is not None:
        report = _tracker.TrackedReport.from_dict(new_report)
        if any(existing.key == report.key for existing in reports):
            _fail("a report with this id already exists for that platform; "
                  "use 'report_id' with an 'event' to update it")
        wanted = params.get("report_id")
        if wanted and _tracker.TrackedReport(id=wanted).id != report.id:
            _fail("'report_id' does not match the id of the report being added")
        if len(reports) >= _tracker.MAX_REPORTS:
            _fail(f"the tracker holds at most {_tracker.MAX_REPORTS} reports", "too_large")
        reports.append(report)
        index = len(reports) - 1
        added = True
    else:
        index = _find_report(reports, params.get("report_id"), params.get("platform"))
    previous = reports[index].status
    if event is not None:
        reports[index] = _tracker.apply_event(reports[index], event, force=bool(params.get("force")))
    updated = reports[index]
    return _fit({
        "report_id": updated.id,
        "added": added,
        "event_applied": event is not None,
        "previous_status": previous,
        "status": updated.status,
        "report_count": len(reports),
        "tracker": _tracker_document(reports),
        "saved": False,
        "note": _NOT_SAVED,
    }, "the tracker data")


def _run_tracker_summary(params: Dict[str, Any], ctx: Any) -> Any:
    reports = _tracker_reports(params["tracker"])
    now = _clock(params, ctx)
    thresholds = _optional_object(params.get("thresholds"), "thresholds", _MAX_SMALL_OBJECT_CHARS)
    out: Dict[str, Any] = {
        "report_count": len(reports),
        "stats": _tracker.stats(reports, now=now),
        "lessons": _tracker.lessons(reports),
    }
    if now is None:
        out["needs_attention"] = None
        out["needs_attention_total"] = None
        out["needs_attention_note"] = "Pass 'now' (ISO 8601) to list the reports that need attention."
    else:
        attention = _tracker.needs_attention(reports, now=now, thresholds=thresholds)
        out["needs_attention"] = attention[:_MAX_ATTENTION]
        out["needs_attention_total"] = len(attention)
    if (params.get("report_id") or "").strip():
        report = reports[_find_report(reports, params.get("report_id"), params.get("platform"))]
        out["report"] = {
            "id": report.id,
            "platform": report.platform,
            "status": report.status,
            "timeline": _tracker.timeline(report),
            "sla": _tracker.sla_metrics(report, now=now).to_dict(),
            "timeline_markdown": _tracker.render_timeline_markdown(
                report, include_amounts=bool(params.get("include_amounts"))),
        }
    out["saved"] = False
    out["note"] = ("Counts and dates read from the tracker data you passed in. Nothing was saved, "
                   "sent or looked up on a platform.")
    return _fit(out, "the tracker summary")


def _run_tracker_draft(params: Dict[str, Any], ctx: Any) -> Any:
    reports = _tracker_reports(params["tracker"])
    report = reports[_find_report(reports, params["report_id"], params.get("platform"))]
    kind = params.get("kind") or "status"
    tone = params.get("tone") or "neutral"
    points = params.get("points") or None
    assumptions = params.get("assumptions") or None
    if kind == "reassessment":
        return _tracker.severity_reassessment_draft(report, points=points or [],
                                                    assumptions=assumptions, tone=tone)
    now = _clock(params, ctx)
    if now is None:
        _fail("a follow-up draft needs 'now' (an ISO 8601 date or date-time)", "missing_parameter")
    return _tracker.followup_draft(report, now=now, tone=tone, points=points, request=kind)


def _run_tracker_import(params: Dict[str, Any], ctx: Any) -> Any:
    state_map = _optional_object(params.get("state_map"), "state_map", _MAX_SMALL_OBJECT_CHARS)
    result = _tracker.import_platform_csv(params["text"], platform=params["platform"],
                                          state_map=state_map)
    reports = list(result.reports)
    return _fit({
        "platform": result.platform,
        "rows": result.rows,
        "skipped": result.skipped,
        "report_count": len(reports),
        "columns": dict(result.columns),
        "warnings": list(result.warnings),
        "tracker": _tracker_document(reports),
        "saved": False,
        "note": _NOT_SAVED,
    }, "the imported tracker data")


# --------------------------------------------------------------------------- examples

_EXAMPLE_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"

_EXAMPLE_REPORT: Dict[str, Any] = {
    "title": "IDOR in invoice download lets one customer read another customer's invoices",
    "summary": "The invoice endpoint does not check that the invoice belongs to the signed-in customer.",
    "asset": "https://api.example.com",
    "weakness": "Insecure Direct Object Reference",
    "cwe_id": 639,
    "severity": "medium",
    "cvss_vector": _EXAMPLE_VECTOR,
    "steps_to_reproduce": [
        "Sign in as test account A (customer role) and note the id of one of its invoices.",
        "Sign in as test account B (customer role) and request GET /api/v1/invoices/<id of A>.",
        "Expected: 403 or 404. Actual: 200 with the invoice of account A.",
    ],
    "affected_components": [{"endpoint": "GET /api/v1/invoices/{id}", "parameter": "id"}],
    "attacker_capabilities": ["Read the invoices of any customer by changing the id."],
    "impact": "Any signed-in customer can read billing names and addresses of other customers.",
    "remediation": ["Check that the invoice belongs to the customer of the session before returning it."],
    "program_name": "Example Program",
}

_EXAMPLE_TRACKER: Dict[str, Any] = {
    "version": 1,
    "reports": [{
        "id": "R-1001",
        "platform": "example-platform",
        "program": "Example Program",
        "title": "IDOR in invoice download",
        "weakness": "IDOR",
        "asset": "api.example.com",
        "severity_claimed": "high",
        "severity_final": "medium",
        "status": "triaged",
        "events": [
            {"timestamp": "2026-01-05T10:00:00Z", "kind": "submitted"},
            {"timestamp": "2026-01-07T09:00:00Z", "kind": "triaged"},
            {"timestamp": "2026-01-09T09:00:00Z", "kind": "severity-changed", "severity": "medium",
             "note": "Rated medium because an account is required."},
        ],
    }],
}

_EXAMPLE_ITEMS: List[Dict[str, Any]] = [
    {"title": "Strict-Transport-Security header is missing", "severity": "low",
     "url": "https://www.example.com/", "kind": "headers.hsts-missing", "cwe": 319,
     "description": "The response carries no Strict-Transport-Security header."},
    {"title": "Invoice of another account is returned", "severity": "high", "status": "confirmed",
     "url": "https://api.example.com/api/v1/invoices/1001", "cwe": 639,
     "evidence": "GET /api/v1/invoices/1001 as account B returned 200"},
]


# --------------------------------------------------------------------------- catalogue

def _report_param() -> Any:
    return _tk.Param("report", "json", required=True,
                     description="Report draft object (title, summary, asset, weakness, severity, "
                                 "steps_to_reproduce, impact, remediation, evidence ...).")


def _tracker_param(required: bool = True) -> Any:
    return _tk.Param("tracker", "json", required=required,
                     description="Tracker data: the tracker JSON document or a list of report objects. "
                                 "It is read from this parameter only and never stored.")


def _now_param() -> Any:
    return _tk.Param("now", "string", max_chars=40,
                     description="Reference time as ISO 8601 (for example 2026-02-10); used when the "
                                 "workspace supplies no clock. The system clock is never read.")


def operations() -> List[Any]:
    """Every ``reportkit`` operation of the toolkit registry, in a stable order."""
    op = _tk.Operation
    param = _tk.Param
    return [
        # ------------------------------------------------------------------ cvss
        op(
            id=f"{_GROUP}.cvss_score",
            title="Score a CVSS vector",
            summary="Validates, normalises, explains and scores a CVSS v2.0/v3.x vector offline "
                    "(v4.0 vectors are validated and explained, not scored).",
            run=_run_cvss_score,
            params=(param("vector", "string", required=True, max_chars=_cvss.MAX_VECTOR_CHARS,
                          description="CVSS vector, for example CVSS:3.1/AV:N/AC:L/...; a v2.0 "
                                      "vector has no prefix."),),
            returns="json",
            tags=("cvss", "severity", "scoring"),
            example={"vector": _EXAMPLE_VECTOR},
        ),
        op(
            id=f"{_GROUP}.cvss_build",
            title="Build a CVSS vector",
            summary="Builds a canonical CVSS vector from named metrics offline and returns it "
                    "with its explanation and score.",
            run=_run_cvss_build,
            params=(
                param("metrics", "json", required=True,
                      description="Object of metric to value; short or long names work, for example "
                                  "{\"AV\": \"N\", \"attack_complexity\": \"low\"}."),
                param("version", "enum", choices=tuple(_cvss.SUPPORTED_VERSIONS), default="3.1",
                      description="CVSS version of the vector."),
            ),
            returns="json",
            tags=("cvss", "severity", "vector"),
            example={"version": "3.1", "metrics": {"AV": "N", "AC": "L", "PR": "N", "UI": "R",
                                                   "S": "C", "C": "L", "I": "L", "A": "N"}},
        ),
        op(
            id=f"{_GROUP}.cvss_suggest",
            title="Suggest a CVSS vector from traits",
            summary="Suggests a CVSS v3.1 Base vector from simple yes/no traits offline, as a "
                    "starting point for the researcher to review.",
            run=_run_cvss_suggest,
            params=(param("traits", "json", required=True,
                          description="Object of traits: network_reachable, complex_attack, "
                                      "auth_required, admin_required, user_interaction, scope_change, "
                                      "confidentiality, integrity, availability."),),
            returns="json",
            tags=("cvss", "severity", "suggestion"),
            example={"traits": {"auth_required": True, "confidentiality": "high", "integrity": "low"}},
        ),
        # ------------------------------------------------------------------ taxonomy
        op(
            id=f"{_GROUP}.taxonomy_search",
            title="Search weakness labels",
            summary="Searches RAVEN's curated CWE and smart-contract weakness tables by keyword "
                    "offline and returns ranked label suggestions.",
            run=_run_taxonomy_search,
            params=(
                param("text", "string", required=True, max_chars=_taxonomy.MAX_QUERY_CHARS,
                      description="Short query such as idor, open redirect or CWE-79."),
                param("limit", "integer", default=10,
                      description=f"Most matches to return (1 to {_taxonomy.MAX_LIMIT})."),
            ),
            returns="json",
            tags=("cwe", "taxonomy", "labels"),
            example={"text": "open redirect", "limit": 5},
        ),
        op(
            id=f"{_GROUP}.taxonomy_cwe",
            title="Look up a CWE entry",
            summary="Looks one CWE id up in RAVEN's curated offline subset and lists its name, "
                    "description, usual severity range and OWASP categories.",
            run=_run_taxonomy_cwe,
            params=(param("cwe", "string", required=True, max_chars=32,
                          description="CWE id, written as 79 or CWE-79."),),
            returns="json",
            tags=("cwe", "taxonomy", "owasp"),
            example={"cwe": "CWE-639"},
        ),
        op(
            id=f"{_GROUP}.taxonomy_owasp",
            title="Look up an OWASP category",
            summary="Lists the categories of an OWASP Top 10 list, or one category with its "
                    "mapped CWE ids, from offline tables.",
            run=_run_taxonomy_owasp,
            params=(
                param("family", "enum", choices=_FAMILIES, default=_FAMILIES[0],
                      description="Which list: Top 10 2021, API Security Top 10 2023 or Mobile Top 10 2024."),
                param("category", "string", max_chars=200,
                      description="Category id (A01, API1, M1), number, title or keyword; empty lists all."),
            ),
            returns="json",
            tags=("owasp", "taxonomy", "cwe"),
            example={"family": "api-2023", "category": "API1"},
        ),
        op(
            id=f"{_GROUP}.taxonomy_label_finding",
            title="Suggest labels for a finding",
            summary="Suggests CWE and OWASP labels for one candidate finding from its title and "
                    "description offline, without copying any of its text into the result.",
            run=_run_taxonomy_label,
            params=(param("finding", "json", required=True,
                          description="Finding object with title and description (kind, impact, "
                                      "tags and cwe are read too)."),),
            returns="json",
            tags=("cwe", "owasp", "labels", "finding"),
            example={"finding": {"title": "Stored XSS in profile bio",
                                 "description": "Script saved in the bio field runs for other users."}},
        ),
        # ------------------------------------------------------------------ templates
        op(
            id=f"{_GROUP}.templates_render",
            title="Render a report draft",
            summary="Renders one report draft as text shaped for a platform's form, offline; the "
                    "text is a draft for human review and nothing is submitted or sent.",
            run=_run_templates_render,
            params=(
                _report_param(),
                param("platform", "enum", choices=tuple(_templates.PLATFORM_IDS), default="generic",
                      description="Platform layout of the draft."),
                param("format", "enum", choices=tuple(_templates.FORMATS), default="markdown",
                      description="Output format of the draft text."),
            ),
            returns="text",
            tags=("report", "draft", "template"),
            example={"report": _EXAMPLE_REPORT, "platform": "generic", "format": "markdown"},
        ),
        op(
            id=f"{_GROUP}.templates_quality",
            title="Check report completeness",
            summary="Scores how complete a report draft is, lists what is missing or weak and "
                    "suggests titles, offline; it does not judge validity and submits nothing.",
            run=_run_templates_quality,
            params=(_report_param(),),
            returns="json",
            tags=("report", "draft", "quality"),
            example={"report": _EXAMPLE_REPORT},
        ),
        op(
            id=f"{_GROUP}.templates_redact_evidence",
            title="Redact captured evidence",
            summary="Masks credential-shaped values in one captured request or response offline "
                    "and names the kinds of value that were masked.",
            run=_run_templates_redact,
            params=(param("text", "text", required=True, max_chars=200_000,
                          description="Captured request or response text; the first 32,000 "
                                      "characters are examined and returned."),),
            returns="json",
            tags=("evidence", "redaction", "report"),
            example={"text": "GET /api/v1/invoices/1001 HTTP/1.1\nHost: api.example.com\n"
                             "Cookie: session=" + "example" + "-" + "placeholder" + "\n"},
        ),
        op(
            id=f"{_GROUP}.templates_platforms",
            title="List report layouts",
            summary="Describes the report layouts RAVEN can draft for (expected form fields, "
                    "section titles, notes) from offline tables.",
            run=_run_templates_platforms,
            params=(param("platform", "enum", choices=tuple(_templates.PLATFORM_IDS),
                          description="One platform layout; empty lists all."),),
            returns="json",
            tags=("report", "template", "platforms"),
            example={"platform": "generic"},
        ),
        # ------------------------------------------------------------------ triage_check
        op(
            id=f"{_GROUP}.triage_check_run",
            title="Self-triage a report draft",
            summary="Runs offline keyword checks on one report draft for common push-back reasons "
                    "and returns advice; it is not a verdict and nothing is submitted.",
            run=_run_triage,
            params=(
                _report_param(),
                param("context", "json",
                      description="Optional program context object: in_scope, out_of_scope_assets, "
                                  "excluded_issue_classes, known_issues, previous_titles ... An active "
                                  "workspace scope replaces in_scope."),
            ),
            returns="json",
            tags=("report", "draft", "triage", "self-check"),
            example={"report": _EXAMPLE_REPORT,
                     "context": {"in_scope": ["*.example.com"],
                                 "excluded_issue_classes": ["Missing security headers", "Self-XSS"]}},
        ),
        op(
            id=f"{_GROUP}.triage_check_excluded_classes",
            title="List commonly excluded classes",
            summary="Lists issue classes that programs often exclude, with when each is still "
                    "reportable, from RAVEN's offline summary (not any program's policy).",
            run=_run_triage_classes,
            params=(param("class_id", "string", max_chars=60,
                          description="One class id such as self-xss; empty lists all."),),
            returns="json",
            tags=("triage", "policy", "exclusions"),
            example={"class_id": "self-xss"},
        ),
        # ------------------------------------------------------------------ export
        op(
            id=f"{_GROUP}.export_render",
            title="Export findings to a format",
            summary="Renders candidate findings or signals as SARIF, CSV, JSON, JSON Lines, "
                    "Markdown, HTML, JUnit or DefectDojo text offline, redacted; the document is "
                    "returned in the result and no file is written.",
            run=_run_export_render,
            params=(
                param("items", "json", required=True,
                      description=f"Array of finding or signal objects (at most {_MAX_EXPORT_ITEMS})."),
                param("format", "enum", required=True, choices=tuple(_export.FORMATS),
                      description="Export format."),
                param("name", "string", default="raven-export", max_chars=80,
                      description="Base of the suggested file name; a label only, never a path."),
                param("title", "string", max_chars=200,
                      description="Document title (Markdown and HTML only)."),
                param("group_by", "enum", choices=_GROUP_BY,
                      description="Grouping of the Markdown report (Markdown only)."),
                param("columns", "list",
                      description="Columns of the CSV export, in order (CSV only)."),
            ),
            returns="json",
            tags=("export", "sarif", "csv", "markdown"),
            example={"items": _EXAMPLE_ITEMS, "format": "markdown", "name": "example-review"},
        ),
        op(
            id=f"{_GROUP}.export_items",
            title="Normalise findings for export",
            summary="Normalises candidate findings or signals into the redacted, ordered rows "
                    "every exporter uses, offline, so they can be reviewed before an export.",
            run=_run_export_items,
            params=(param("items", "json", required=True,
                          description=f"Array of finding or signal objects (at most {_MAX_EXPORT_ITEMS})."),),
            returns="json",
            tags=("export", "findings", "redaction"),
            example={"items": _EXAMPLE_ITEMS},
        ),
        op(
            id=f"{_GROUP}.export_redact_text",
            title="Redact credentials in text",
            summary="Masks credential-shaped content in free text offline and counts the "
                    "replacements (pattern based).",
            run=_run_export_redact,
            params=(
                param("text", "text", required=True, max_chars=500_000,
                      description="Text to redact."),
                param("url", "boolean", default=False,
                      description="Use a URL-safe replacement word so a redacted URL stays usable."),
            ),
            returns="json",
            tags=("redaction", "export", "secrets"),
            example={"text": "curl https://api.example.com/v1/me -H 'Authorization: Bearer "
                             + "example" + "placeholder" + "token" + "000000" + "'"},
        ),
        # ------------------------------------------------------------------ tracker
        op(
            id=f"{_GROUP}.tracker_update",
            title="Update report tracker data",
            summary="Adds a report and/or applies one dated event to tracker data passed in and "
                    "returns the updated data, offline; nothing is stored or sent.",
            run=_run_tracker_update,
            params=(
                _tracker_param(required=False),
                param("report", "json",
                      description="New report object to add (needs an id); omit to update an existing one."),
                param("report_id", "string", max_chars=120,
                      description="Id of the report the event applies to."),
                param("platform", "string", max_chars=60,
                      description="Platform label, needed only when two reports share an id."),
                param("event", "json",
                      description="Event object: timestamp (ISO 8601), kind, and optional actor, note, "
                                  "status, severity, amount, currency, due."),
                param("force", "boolean", default=False,
                      description="Accept an out-of-order event or a transition the state table "
                                  "does not allow (for importing history)."),
            ),
            returns="json",
            tags=("tracker", "reports", "lifecycle"),
            example={"tracker": _EXAMPLE_TRACKER, "report_id": "R-1001",
                     "event": {"timestamp": "2026-01-20T12:00:00Z", "kind": "accepted",
                               "note": "Accepted as valid."}},
        ),
        op(
            id=f"{_GROUP}.tracker_summary",
            title="Summarise report tracker data",
            summary="Derives statistics, neutral observations, reports needing attention and one "
                    "report's timeline from tracker data passed in, offline; nothing is stored or sent.",
            run=_run_tracker_summary,
            params=(
                _tracker_param(),
                _now_param(),
                param("report_id", "string", max_chars=120,
                      description="Add the timeline and response times of this report."),
                param("platform", "string", max_chars=60,
                      description="Platform label, needed only when two reports share an id."),
                param("thresholds", "json",
                      description="Optional day thresholds: researcher_days, no_response_days, "
                                  "unresolved_days, disclosure_window_days."),
                param("include_amounts", "boolean", default=False,
                      description="Show bounty amounts in the Markdown timeline (off by default)."),
            ),
            returns="json",
            tags=("tracker", "reports", "timeline", "metrics"),
            example={"tracker": _EXAMPLE_TRACKER, "now": "2026-02-10T00:00:00Z", "report_id": "R-1001"},
        ),
        op(
            id=f"{_GROUP}.tracker_draft",
            title="Draft a follow-up message",
            summary="Drafts a short, courteous follow-up or severity-reassessment message from "
                    "tracker data passed in, offline; the text is for the researcher to edit and "
                    "send by hand and nothing is sent.",
            run=_run_tracker_draft,
            params=(
                _tracker_param(),
                param("report_id", "string", required=True, max_chars=120,
                      description="Id of the report the message is about."),
                param("kind", "enum", choices=_DRAFT_KINDS, default="status",
                      description="status: ask for an update; severity: follow-up asking for a second "
                                  "look; reassessment: structured severity request."),
                param("tone", "enum", choices=tuple(_tracker.TONES), default="neutral",
                      description="Tone of the fixed wording."),
                param("points", "list",
                      description="Technical facts to include (needed for severity and reassessment); "
                                  "points that read as pressure are left out."),
                param("assumptions", "list",
                      description="Reasons the program gave for the current rating (reassessment only)."),
                param("platform", "string", max_chars=60,
                      description="Platform label, needed only when two reports share an id."),
                _now_param(),
            ),
            returns="text",
            tags=("tracker", "draft", "follow-up"),
            example={"tracker": _EXAMPLE_TRACKER, "report_id": "R-1001", "kind": "reassessment",
                     "points": ["Any customer account can read the invoices of every other customer.",
                                "Invoice ids are sequential, so no guessing is needed."]},
        ),
        op(
            id=f"{_GROUP}.tracker_import_csv",
            title="Import a report list from CSV",
            summary="Reads CSV text of the researcher's own report list into tracker data and "
                    "returns it with warnings, offline; nothing is stored or fetched.",
            run=_run_tracker_import,
            params=(
                param("text", "text", required=True, max_chars=1_000_000,
                      description="CSV text with a header row (id, title, state, severity, bounty, created ...)."),
                param("platform", "string", required=True, max_chars=60,
                      description="Platform label given to every imported report."),
                param("state_map", "json",
                      description="Optional object mapping state words to tracker statuses, for "
                                  "example {\"Pending triage\": \"submitted\"}."),
            ),
            returns="json",
            tags=("tracker", "csv", "import"),
            example={"platform": "example-platform",
                     "text": "id,title,state,severity,created\n"
                             "1001,IDOR in invoice download,Triaged,high,2026-01-05\n"
                             "1002,Open redirect after login,Resolved,low,2026-01-12\n"},
        ),
    ]
