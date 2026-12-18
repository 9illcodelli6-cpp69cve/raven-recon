"""Toolkit operations for a hunter's own bookkeeping: coverage ledger, write-up scaffolds, work log.

Group ``reportkit``:

* ``raven.reportkit.hunt_coverage``: the coverage ledger of a manual review pass
  (plan, record, summary, next steps, Markdown views, the review catalogue).
* ``raven.reportkit.poc_scaffold``: text scaffolds for the "steps to reproduce"
  part of a report about a finding the researcher already verified by hand.
* ``raven.reportkit.worklog``: the chained, append-only work log of an engagement.

Contract of every operation in this module:

* Nothing is stored. An operation that changes a ledger or a log takes the
  current one as a parameter and RETURNS the new one under ``ledger`` or
  ``log``; it never writes a file. Saving the returned value and passing it
  back on the next call is up to the caller. A result that would not fit the
  registry's output limit is refused as a whole, so a ledger or a log is never
  returned cut.
* Nothing is sent, fetched, run or compiled, and the clock is never read. An
  entry time is the ``when`` parameter or, when that is absent, the injected
  ``ctx.now`` written as UTC; with neither the call is refused with "when is
  required". No time is invented.
* The scaffold operations return text for a human reader. Request text is the
  redacted raw form only: the curl rendering of the wrapped module is not
  offered here, so no operation produces a command line or a script that sends
  a request. The Foundry skeleton is comments and ``TODO`` markers.
* ``ctx.scope`` is only read, and only by the steps operation, where it filters:
  a request to a host outside it is left out and listed under ``omitted``. A
  scope is never built, widened or edited from parameters. A context scope that
  is not a ``raven.scope.Scope`` is refused instead of being skipped.
* Credential masking is done by the wrapped modules on the way in (pattern
  based, best effort; see their docstrings). The assemble operation adds one
  pass over sections handed in as text, because the wrapped function embeds
  those after shape-based masking only. A ``<PLACEHOLDER>`` already in such a
  section is kept together with the header or field name right before it, so
  a raw value that shares a credential header with a placeholder can stay. A
  secret with no recognisable name or shape is not detected. Do not paste
  secrets into notes.
* Statuses, entries and notes are the researcher's own statements. Coverage
  figures, open items and signals describe the records, never a target, and
  none of them is a verdict.

Notes on the wrapped modules (they are not changed)
    * A ledger or a log arrives through the registry's ``json`` type, so JSON
      text is parsed by the registry before the module validates the fields.
      The module's own text parser (which also rejects a repeated key) is only
      reached when the value is still text after that.
    * ``hunt_coverage.record`` allows a record without a time. The record
      operation asks for one (``when`` or the context clock) so that the
      per-day progress view and a later merge have something to order by.
"""
from __future__ import annotations

import json
import math
import re
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Tuple

from raven.reportkit import hunt_coverage, poc_scaffold, worklog
from raven.reportkit.export import redact_text
from raven.scope import Scope

from . import OpContext, Operation, Param, ToolkitError

__all__ = ["operations"]

_GROUP = "reportkit"

_STATE_BUDGET = 1_500_000            # serialized characters of a returned ledger or log
_TEXT_BUDGET = 1_200_000             # characters of rendered Markdown in one result
_VIEW_CHARS = 200_000                # characters of the day page returned next to a new entry
_WHEN_CHARS = 64
_LABEL_CHARS = 200
_NOTE_CHARS = 2_000                  # the ledger keeps 500 of them and marks the cut
_BODY_CHARS = 32_000                 # the log keeps 8,000 of them and marks the cut
_MAX_REQUESTS = 2_000                # captured requests accepted; the module renders the first 200
_MAX_LIST = 100                      # entries of a short list parameter
_SECTION_GUARD = 4_096               # read past the module's size cap, so a split value is seen

_VIEWS = ("summary", "matrix", "progress")
_ALL_KINDS = "all"
_HEADER_FIELDS = ("program", "platform", "engagement_id", "timezone")
# Sections the wrapped assemble() embeds as they are, after shape-based masking only.
_VERBATIM_SECTIONS = ("steps", "expected_vs_actual", "skeleton", "checklist")
_PLACEHOLDER = re.compile(r"<[A-Z][A-Z0-9_]{0,80}>")
_PLACEHOLDER_SPLIT = re.compile(r"(<[A-Z][A-Z0-9_]{0,80}>)")
# The name and separator right before a placeholder, such as "sid=" or "Bearer".
_NAME_TAIL = re.compile(r"[A-Za-z0-9_.\-]{0,40}[=:\"' ]{0,3}\Z")
_MAX_PLACEHOLDER_LINES = 20_000      # lines masked one by one; later ones are masked with the rest
_SENTINEL = "zqph"

_LEDGER_NOTE = ("The updated ledger is under 'ledger'. Nothing was saved, sent or checked against "
                "a target: keep the ledger yourself and pass it back on the next call. A status "
                "is your own statement about a review you did by hand.")
_LOG_NOTE = ("The updated log is under 'log'. Nothing was saved or submitted: keep the log "
             "yourself and pass it back on the next call. 'day' holds the Markdown page of the "
             "entry's date for a dated file. Keep 'head_digest' somewhere else when the log has "
             "to stand as evidence.")
_RENDER_NOTE = "Rendered offline from the log as given; nothing was written. Saving the text is up to you."
_SCAFFOLD_NOTE = ("Text for a human reader. Nothing was sent, run, compiled or saved by this "
                  "operation; read the text before sharing it.")
_CATALOGUE_NOTE = ("Review headings and neutral questions for a person to work through by hand. "
                   "The catalogue holds no test input and no request recipes, and a heading is "
                   "not a statement about any target.")
_VIEW_CUT = "\n\n_view cut at the size limit: render this date with reportkit.worklog_render_\n"
_TEXT_CUT = "\n\n_output cut at the size limit: render one date at a time_\n"


# --------------------------------------------------------------------------- shared helpers

def _stamp(params: Mapping[str, Any], ctx: OpContext) -> str:
    """The entry time: ``when``, else the injected clock as UTC ISO text. Never the real clock."""
    when = params.get("when")
    if isinstance(when, str) and when.strip():
        return when.strip()
    now = getattr(ctx, "now", None)
    if now is None:
        raise ValueError("when is required")
    if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
        raise ValueError("when is required: the context clock is not a usable time")
    try:
        moment = datetime.fromtimestamp(int(now), timezone.utc)
    except (OverflowError, OSError, ValueError):
        raise ValueError("when is required: the context clock is out of range") from None
    return moment.isoformat(timespec="seconds")


def _text(params: Mapping[str, Any], name: str) -> str:
    value = params.get(name)
    return value if isinstance(value, str) else ""


def _short_list(params: Mapping[str, Any], name: str) -> List[str]:
    values = params.get(name)
    if values is None:
        return []
    if not isinstance(values, list) or len(values) > _MAX_LIST:
        raise ToolkitError(f"parameter {name!r} holds at most {_MAX_LIST} entries")
    return values


def _fits(value: Dict[str, Any], what: str) -> Dict[str, Any]:
    """Refuse a ledger or log that the registry would have to cut; a cut one is useless."""
    size = len(json.dumps(value, ensure_ascii=False))
    if size > _STATE_BUDGET:
        raise ToolkitError(
            f"the {what} is too large to return through the toolkit ({size} characters, limit "
            f"{_STATE_BUDGET}); split it or start a new one", "too_large")
    return value


def _cap_text(text: str, limit: int, mark: str) -> Tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    head = text[:limit]
    cut = head.rfind("\n")
    return (head[:cut] if cut > 0 else head) + mark, True


def _signals(found: List[Any]) -> List[Dict[str, Any]]:
    return [signal.to_dict() for signal in found]


# --------------------------------------------------------------------------- hunt_coverage

def _ledger(params: Mapping[str, Any], name: str = "ledger") -> hunt_coverage.Ledger:
    value = params.get(name)
    if isinstance(value, Mapping):
        return hunt_coverage.ledger_from_dict(value)
    if isinstance(value, str) and value.strip():
        return hunt_coverage.from_json(value)
    raise ToolkitError(f"parameter {name!r} must be a coverage ledger (the 'ledger' of an earlier result)")


def _ledger_result(ledger: hunt_coverage.Ledger) -> Dict[str, Any]:
    summary = hunt_coverage.summarize(ledger)
    return {
        "ledger": _fits(ledger.to_dict(), "ledger"),
        "totals": dict(summary.totals),
        "ready_to_conclude": summary.ready_to_conclude,
        "blockers_total": summary.blockers_total,
        "truncated": dict(summary.truncated),
        "plan_notes": list(summary.plan_notes),
        "saved": False,
        "note": _LEDGER_NOTE,
    }


def _run_hunt_coverage_plan(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    items = params.get("items")
    if not isinstance(items, list):
        raise ToolkitError("parameter 'items' must be a JSON list of surface items")
    classes = params.get("classes")
    if classes is not None and not isinstance(classes, list):
        raise ToolkitError("parameter 'classes' must be a JSON list of catalogue ids or class objects")
    exclusions = params.get("exclusions")
    ledger = hunt_coverage.build_plan(items, classes or None, exclusions or None)
    return _ledger_result(ledger)


def _run_hunt_coverage_record(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    ledger = _ledger(params)
    when = _stamp(params, ctx)
    updated = hunt_coverage.record(
        ledger, params["item"], params["class_id"], params["status"],
        note=_text(params, "note"), evidence_ref=_text(params, "evidence_ref"), when=when)
    out = _ledger_result(updated)
    out["recorded"] = updated.records[-1].to_dict()
    return out


def _run_hunt_coverage_summary(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    ledger = _ledger(params)
    out = hunt_coverage.summarize(ledger).to_dict()
    out["signals"] = _signals(hunt_coverage.to_signals(ledger))
    return out


def _run_hunt_coverage_next(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    return hunt_coverage.next_steps(_ledger(params), params["limit"]).to_dict()


def _run_hunt_coverage_markdown(params: Dict[str, Any], ctx: OpContext) -> str:
    ledger = _ledger(params)
    view = params.get("view") or "summary"
    rows = params.get("max_rows")
    if view == "matrix":
        return hunt_coverage.render_matrix_markdown(ledger, **({} if rows is None else {"max_rows": rows}))
    if view == "progress":
        return hunt_coverage.render_progress_markdown(
            ledger, **({} if rows is None else {"max_rows_per_day": rows}))
    return hunt_coverage.render_summary_markdown(ledger, **({} if rows is None else {"max_rows": rows}))


def _run_hunt_coverage_catalogue(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    kind = params.get("kind") or _ALL_KINDS
    classes = [cls.to_dict() for cls in hunt_coverage.CATALOGUE
               if kind == _ALL_KINDS or kind in cls.applies_to]
    return {
        "measured": "The built-in review classes, read from the module; no target data is involved.",
        "kind": kind,
        "count": len(classes),
        "classes": classes,
        "surface_kinds": list(hunt_coverage.SURFACE_KINDS),
        "statuses": list(hunt_coverage.STATUSES),
        "tested_statuses": list(hunt_coverage.TESTED_STATUSES),
        "open_statuses": list(hunt_coverage.OPEN_STATUSES),
        "tag_weights": dict(hunt_coverage.TAG_WEIGHTS),
        "high_priority": hunt_coverage.HIGH_PRIORITY,
        "limits": list(hunt_coverage.LIMITS),
        "note": _CATALOGUE_NOTE,
    }


# --------------------------------------------------------------------------- poc_scaffold

def _scaffold(result: poc_scaffold.ScaffoldResult) -> Dict[str, Any]:
    out = result.to_dict()
    out["signals"] = _signals(poc_scaffold.to_signals(result))
    out["sent"] = False
    out["note"] = _SCAFFOLD_NOTE
    return out


def _run_poc_scaffold_steps(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    requests = params.get("requests")
    if not isinstance(requests, list):
        raise ToolkitError("parameter 'requests' must be a JSON list of captured requests")
    if len(requests) > _MAX_REQUESTS:
        raise ToolkitError(f"parameter 'requests' holds at most {_MAX_REQUESTS} requests", "too_large")
    placeholders = params.get("placeholders")
    if placeholders is not None and not isinstance(placeholders, Mapping):
        raise ToolkitError("parameter 'placeholders' must be an object of identity label to description")
    scope = getattr(ctx, "scope", None)
    if scope is not None and not isinstance(scope, Scope):
        # Rendering without the check would show hosts the workspace may exclude.
        raise ToolkitError("the workspace scope is not usable, so nothing was rendered", "operation_failed")
    known = _short_list(params, "known_secrets")
    result = poc_scaffold.reproduction_steps(
        requests, scope=scope, placeholders=placeholders or None, title=_text(params, "title"),
        style="raw", known_secrets=known or None)
    return _scaffold(result)


def _run_poc_scaffold_expected(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    expected = params.get("expected") or []
    actual = params.get("actual") or []
    if not expected and not actual:
        raise ToolkitError("pass 'expected', 'actual' or both", "missing_parameter")
    return _scaffold(poc_scaffold.expected_vs_actual(expected, actual))


def _run_poc_scaffold_foundry(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    extra: Dict[str, Any] = {}
    actors = _short_list(params, "actors")
    if actors:
        extra["actors"] = actors
    result = poc_scaffold.foundry_test_skeleton(
        params["contract_name"], test_name=_text(params, "test_name"), fork=bool(params.get("fork")),
        solidity_version=_text(params, "solidity_version") or "^0.8.20",
        imports=_short_list(params, "imports"), notes=_short_list(params, "notes"), **extra)
    return _scaffold(result)


def _run_poc_scaffold_checklist(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    return _scaffold(poc_scaffold.checklist(params["kind"]))


def _mask_placeholder_line(line: str) -> str:
    """Mask one line around its placeholders without losing a placeholder."""
    names = _PLACEHOLDER.findall(line)
    if _SENTINEL not in line:
        probe = line
        for index, name in enumerate(names):
            probe = probe.replace(name, f"{_SENTINEL}{index}q", 1)
        masked = redact_text(probe)[0]
        for index, name in enumerate(names):
            token = f"{_SENTINEL}{index}q"
            if masked.count(token) != 1:
                break
            masked = masked.replace(token, name, 1)
        else:
            return line[:len(line) - len(line.lstrip())] + masked.lstrip()
    # The masker took a placeholder for the credential it stands for. Mask the text between
    # the placeholders instead, and keep the words right before one (its header or field name).
    parts = _PLACEHOLDER_SPLIT.split(line)
    for index in range(0, len(parts), 2):
        part = parts[index]
        if not part.strip():
            continue
        body = part.strip()
        masked = redact_text(body)[0]
        if index + 1 < len(parts) and not masked.endswith(_NAME_TAIL.search(body).group(0)):
            continue
        parts[index] = part[:len(part) - len(part.lstrip())] + masked + part[len(part.rstrip()):]
    return "".join(parts)


def _mask_run(lines: List[str]) -> List[str]:
    """Mask a run of placeholder-free lines in one pass, keeping the line structure."""
    start, end = 0, len(lines)
    while start < end and not lines[start].strip():
        start += 1
    while end > start and not lines[end - 1].strip():
        end -= 1
    core = lines[start:end]
    if not core:
        return lines
    masked = redact_text("\n".join(core))[0].split("\n")
    if len(masked) != len(core):
        # The masker dropped or joined a line: keep the structure and mask line by line.
        masked = [redact_text(line)[0] if line.strip() else line for line in core]
    return lines[:start] + masked + lines[end:]


def _mask_section(text: str) -> Tuple[str, bool]:
    """Credential masking for a section handed in as text; returns ``(text, cut)``."""
    limit = poc_scaffold.MAX_OUTPUT_CHARS + _SECTION_GUARD
    cut = len(text) > limit
    out: List[str] = []
    run: List[str] = []
    single = 0
    for line in text[:limit].replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if single < _MAX_PLACEHOLDER_LINES and "<" in line and _PLACEHOLDER.search(line):
            single += 1
            out.extend(_mask_run(run))
            run = []
            out.append(_mask_placeholder_line(line))
        else:
            run.append(line)
    out.extend(_mask_run(run))
    return "\n".join(out), cut


def _run_poc_scaffold_assemble(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    sections = params.get("sections")
    if not isinstance(sections, Mapping):
        raise ToolkitError("parameter 'sections' must be an object of section name to text")
    prepared: Dict[str, Any] = dict(sections)
    cut = False
    for key in _VERBATIM_SECTIONS:
        value = prepared.get(key)
        if isinstance(value, str):
            prepared[key], was_cut = _mask_section(value)
        elif isinstance(value, Mapping) and isinstance(value.get("text"), str):
            masked, was_cut = _mask_section(value["text"])
            prepared[key] = dict(value, text=masked)
        else:
            continue
        cut = cut or was_cut
    out = _scaffold(poc_scaffold.assemble(prepared))
    if cut:
        out["truncated"] = True
        out["notes"] = list(out["notes"]) + ["A section was longer than the size cap and was cut before it was read."]
    return out


# --------------------------------------------------------------------------- worklog

def _log(params: Mapping[str, Any]) -> worklog.WorkLog:
    value = params.get("log")
    if isinstance(value, Mapping):
        return worklog.WorkLog.from_dict(value)
    if isinstance(value, str) and value.strip():
        return worklog.from_json(value)
    raise ToolkitError("parameter 'log' must be a work log (the 'log' of an earlier result)")


def _log_result(log: worklog.WorkLog) -> Dict[str, Any]:
    entry = log.entries[-1]
    check = worklog.verify(log)
    day = worklog.render_day(log, entry.date)
    text, cut = _cap_text(day.text, _VIEW_CHARS, _VIEW_CUT)
    return {
        "log": _fits(log.to_dict(), "log"),
        "entry": entry.to_dict(),
        "entries": len(log.entries),
        "head_digest": check.head_digest,
        "chain_ok": check.ok,
        "day": {"date": entry.date, "markdown": text, "truncated": cut or day.truncated},
        "saved": False,
        "note": _LOG_NOTE,
    }


def _run_worklog_add(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    header = {name: _text(params, name) for name in _HEADER_FIELDS if _text(params, name).strip()}
    if params.get("log") is None:
        if "program" not in header:
            raise ToolkitError("pass 'log' to extend a log, or 'program' to start a new one",
                               "missing_parameter")
        log = worklog.WorkLog(**header)
    else:
        if header:
            raise ToolkitError("program, platform, engagement_id and timezone are only used to start a new log")
        log = _log(params)
    stamp = _stamp(params, ctx)
    updated = worklog.add_entry(
        log, params["kind"], params["title"], _text(params, "body"), when=stamp,
        target=_text(params, "target"), tags=_short_list(params, "tags"),
        refs=_short_list(params, "refs"), duration_minutes=params.get("duration_minutes"))
    return _log_result(updated)


def _run_worklog_amend(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    log = _log(params)
    stamp = _stamp(params, ctx)
    return _log_result(worklog.amend(log, params["seq"], params["text"], when=stamp))


def _run_worklog_render(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    log = _log(params)
    date = _text(params, "date").strip()
    split = bool(params.get("split"))
    if date and split:
        raise ToolkitError("pass 'date' for one day or 'split' for one page per day, not both")
    if split:
        pages: List[Dict[str, str]] = []
        left = _TEXT_BUDGET
        omitted = 0
        for day, text in worklog.split_by_day(log).items():
            if len(text) > left:
                omitted += 1
                continue
            left -= len(text)
            pages.append({"date": day, "markdown": text})
        return {
            "pages": pages,
            "days": len(pages) + omitted,
            "pages_omitted": omitted,
            "truncated": omitted > 0,
            "entries_total": len(log.entries),
            "measured": "entries of the log as given, one standalone page per local date written in each entry",
            "notes": [_RENDER_NOTE,
                      "A page that does not fit the size limit is left out and counted; render that date alone."],
        }
    rendered = worklog.render_day(log, date) if date else worklog.render_markdown(log)
    out = rendered.to_dict()
    out["text"], cut = _cap_text(rendered.text, _TEXT_BUDGET, _TEXT_CUT)
    out["truncated"] = bool(out["truncated"]) or cut
    out["notes"] = list(out["notes"]) + [_RENDER_NOTE]
    return out


def _run_worklog_summary(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    log = _log(params)
    since = _text(params, "since").strip() or None
    until = _text(params, "until").strip() or None
    out = worklog.summarize(log, since=since, until=until, infer_gaps=bool(params.get("infer_gaps"))).to_dict()
    out["signals"] = _signals(worklog.to_signals(log))
    return out


def _run_worklog_verify(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    return worklog.verify(_log(params)).to_dict()


def _run_worklog_handoff(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    out = worklog.handoff(_log(params), params["limit"]).to_dict()
    out["notes"] = list(out["notes"]) + [_RENDER_NOTE]
    return out


# --------------------------------------------------------------------------- examples

_EX_ITEMS = [
    {"id": "orders-read", "kind": "endpoint", "label": "GET /api/orders/{id}",
     "tags": ["object-id", "pii"], "in_scope": True},
    {"id": "login", "kind": "auth-flow", "label": "Password login", "tags": ["auth"], "in_scope": True},
    {"id": "legacy-host", "kind": "host", "label": "legacy.example.com", "in_scope": False},
]
_EX_CLASSES = ["access-control-object", "auth-login", "rate-limits", "security-headers"]
_EX_WHEN = "2026-01-15T09:30:00+00:00"
_EX_NOTE = "Compared the response for identity B by hand; the order of identity A was refused."


def _example_ledger() -> Dict[str, Any]:
    ledger = hunt_coverage.build_plan(_EX_ITEMS, _EX_CLASSES, ["rate limiting"])
    ledger = hunt_coverage.record(ledger, "orders-read", "access-control-object", "tested-nothing-found",
                                  note=_EX_NOTE, evidence_ref="worklog #3", when=_EX_WHEN)
    return ledger.to_dict()


def _example_log() -> Dict[str, Any]:
    log = worklog.WorkLog(program="Example program", platform="example-platform", timezone="UTC")
    log = worklog.add_entry(log, "recon", "Listed the order endpoints from the captured traffic",
                            when="2026-01-15T08:00:00+00:00", target="api.example.com",
                            tags=["api"], duration_minutes=40)
    log = worklog.add_entry(log, "hypothesis", "Order ids may resolve for another identity",
                            "To compare by hand with the second test account.",
                            when="2026-01-15T08:45:00+00:00", target="api.example.com")
    log = worklog.add_entry(log, "todo", "Read the login flow of the mobile client",
                            when="2026-01-15T09:00:00+00:00", target="app.example.com")
    return log.to_dict()


def _example_requests() -> List[Dict[str, Any]]:
    # Fake values built from pieces; the steps show placeholders in their place.
    session = "example" + "session" + "0123456789"
    bearer = "example" + "-access-" + "0123456789abcdef"
    return [
        {"method": "GET", "url": "https://api.example.com/api/orders/1001",
         "headers": {"Authorization": "Bearer " + bearer, "Accept": "application/json"},
         "note": "Read order 1001 as its owner", "identity": "user A"},
        {"method": "GET", "url": "https://api.example.com/api/orders/1001",
         "headers": {"Cookie": "session=" + session, "Accept": "application/json"},
         "note": "Request the same order with the second test account and compare the response by hand",
         "identity": "user B"},
    ]


# --------------------------------------------------------------------------- registry entries

def _op(name: str, title: str, summary: str, run: Callable[[Dict[str, Any], OpContext], Any],
        params: Tuple[Param, ...], tags: Tuple[str, ...], example: Mapping[str, Any],
        returns: str = "json") -> Operation:
    return Operation(id=f"{_GROUP}.{name}", title=title, summary=summary, run=run, params=params,
                     returns=returns, tags=tags, example=example)


def operations() -> List[Operation]:
    """The operations of this module, in a stable order."""
    ledger = Param("ledger", "json", required=True,
                   description="Coverage ledger: the 'ledger' object of an earlier result (or its JSON text).")
    log = Param("log", "json", required=True,
                description="Work log: the 'log' object of an earlier result (or its JSON text).")
    when = Param("when", "string", max_chars=_WHEN_CHARS,
                 description="Entry time as ISO 8601 with an offset, such as 2026-01-31T14:05:00+02:00; "
                             "without it the context clock is used (UTC), and with neither the call is refused.")
    ex_ledger = _example_ledger()
    ex_log = _example_log()
    return [
        _op("hunt_coverage_plan", "Plan review coverage",
            "Builds offline a coverage ledger from a list of surface items: every applicable review "
            "class per item starts as todo; returns the new ledger; saving it is up to you.",
            _run_hunt_coverage_plan,
            (Param("items", "json", required=True,
                   description="List of surface items: objects with kind, label and optionally id, tags, in_scope, notes."),
             Param("classes", "json",
                   description="List of catalogue class ids (or class objects); empty uses the whole built-in catalogue."),
             Param("exclusions", "list",
                   description="Review classes the programme excludes, by id, title or alias; one per line.")),
            ("coverage", "ledger", "plan", "review"),
            {"items": _EX_ITEMS, "classes": _EX_CLASSES, "exclusions": ["rate limiting"]}),
        _op("hunt_coverage_record", "Record a reviewed cell",
            "Records offline your own status for one item and review class in a coverage ledger; "
            "returns the updated ledger; saving it is up to you.",
            _run_hunt_coverage_record,
            (ledger,
             Param("item", "string", required=True, max_chars=_LABEL_CHARS,
                   description="Item id, or the exact label of one surface item of the plan."),
             Param("class_id", "string", required=True, max_chars=48,
                   description="Review class id of the plan, such as access-control-object."),
             Param("status", "enum", required=True, choices=tuple(hunt_coverage.STATUSES),
                   description="Your statement for the cell; tested-nothing-found and not-applicable need a note."),
             Param("note", "text", max_chars=_NOTE_CHARS,
                   description="What was looked at, in your words (500 characters are kept); no secrets."),
             Param("evidence_ref", "string", max_chars=_LABEL_CHARS,
                   description="Where the evidence is, such as a work log entry or a file name of yours."),
             when),
            ("coverage", "ledger", "record", "review"),
            {"ledger": ex_ledger, "item": "login", "class_id": "auth-login", "status": "in-progress",
             "note": "Reading the failed sign-in responses side by side.", "when": "2026-01-15T10:00:00+00:00"}),
        _op("hunt_coverage_summary", "Coverage summary",
            "Reads a coverage ledger offline and returns the coverage figures, what is still open, "
            "what blocks closing the pass and info-level signals about gaps in the records.",
            _run_hunt_coverage_summary, (ledger,),
            ("coverage", "ledger", "summary", "gaps"), {"ledger": ex_ledger}),
        _op("hunt_coverage_next", "Next cells to review",
            "Lists offline the open cells of a coverage ledger, highest priority first, each with "
            "the neutral review question of its class.",
            _run_hunt_coverage_next,
            (ledger,
             Param("limit", "integer", default=10,
                   description=f"Maximum cells returned (1 to {hunt_coverage.MAX_STEPS}).")),
            ("coverage", "ledger", "next", "priority"), {"ledger": ex_ledger, "limit": 5}),
        _op("hunt_coverage_markdown", "Coverage as Markdown",
            "Renders a coverage ledger offline as Markdown text: the summary, the item by class "
            "matrix or the dated progress; nothing is written.",
            _run_hunt_coverage_markdown,
            (ledger,
             Param("view", "enum", default="summary", choices=_VIEWS,
                   description="summary: figures and open cells; matrix: status per item and class; progress: records per day."),
             Param("max_rows", "integer",
                   description="Row cap of the view (rows per day for progress); empty keeps the module default.")),
            ("coverage", "ledger", "markdown", "report"), {"ledger": ex_ledger, "view": "matrix"},
            returns="text"),
        _op("hunt_coverage_catalogue", "Review class catalogue",
            "Lists offline the built-in review classes with their neutral questions, the surface "
            "kinds and the statuses a coverage ledger uses.",
            _run_hunt_coverage_catalogue,
            (Param("kind", "enum", default=_ALL_KINDS,
                   choices=(_ALL_KINDS,) + tuple(hunt_coverage.SURFACE_KINDS),
                   description="Only the classes that apply to this kind of surface item."),),
            ("coverage", "catalogue", "checklist", "review"), {"kind": "graphql"}),
        _op("poc_scaffold_steps", "Reproduction steps (redacted)",
            "Writes offline numbered Markdown steps from requests you captured, with every "
            "credential replaced by a named placeholder and out-of-scope hosts left out; returns "
            "text that nothing sent or ran.",
            _run_poc_scaffold_steps,
            (Param("requests", "json", required=True,
                   description="Ordered list of captured requests: objects with method, url, headers, body, note, identity."),
             Param("title", "string", max_chars=_LABEL_CHARS,
                   description="Short title of the finding, shown above the steps."),
             Param("placeholders", "json",
                   description="Object of identity label to a short description of that test account, for the legend."),
             Param("known_secrets", "list",
                   description="Extra literal values to mask wherever they appear; one per line.")),
            ("report", "steps", "redaction", "scope"),
            {"requests": _example_requests(), "title": "Order of another account is returned",
             "placeholders": {"user A": "first test account", "user B": "second test account"}}),
        _op("poc_scaffold_expected", "Expected versus observed",
            "Writes offline a two-column Markdown table of expected and observed behaviour from "
            "your own words; returns text that nothing sent or ran.",
            _run_poc_scaffold_expected,
            (Param("expected", "list", description="Expected behaviour, one row per line."),
             Param("actual", "list", description="Observed behaviour, one row per line.")),
            ("report", "table", "expected", "observed"),
            {"expected": ["The API answers 403 for the second test account"],
             "actual": ["The API answered 200 with the order of the first test account"]}),
        _op("poc_scaffold_foundry", "Foundry test skeleton",
            "Writes offline the text of an empty forge-std test file for a local proof of concept, "
            "section comments and TODO markers only; returns text that nothing sent or ran.",
            _run_poc_scaffold_foundry,
            (Param("contract_name", "string", required=True, max_chars=64,
                   description="Name of the in-scope contract, a plain identifier."),
             Param("test_name", "string", max_chars=64,
                   description="Name of the test function; empty gives test_poc."),
             Param("fork", "boolean", default=False,
                   description="Add the local fork set-up with its comment that nothing may be broadcast."),
             Param("solidity_version", "string", default="^0.8.20", max_chars=40,
                   description="Pragma version, such as ^0.8.20 or >=0.8.0 <0.9.0."),
             Param("imports", "list", description="Import paths ending in .sol, one per line."),
             Param("actors", "list", description="Actor names for makeAddr; empty keeps the module default."),
             Param("notes", "list", description="Comment lines for the file header, one per line.")),
            ("report", "foundry", "skeleton", "solidity"),
            {"contract_name": "Vault", "test_name": "withdraw_accounting",
             "imports": ["src/Vault.sol"], "notes": ["Commit under review: see the report"]}),
        _op("poc_scaffold_checklist", "Pre-submission checklist",
            "Returns offline a short neutral checklist for the proof-of-concept section of a "
            "report; a reminder list, text that nothing sent or ran.",
            _run_poc_scaffold_checklist,
            (Param("kind", "enum", required=True, choices=tuple(poc_scaffold.CHECKLIST_KINDS),
                   description="Kind of target the report is about."),),
            ("report", "checklist", "review"), {"kind": "api"}),
        _op("poc_scaffold_assemble", "Assemble report draft",
            "Joins offline a title, a summary and the scaffold sections into one Markdown draft "
            "with fixed headings, masking credential-shaped text again; returns text that nothing "
            "sent or ran.",
            _run_poc_scaffold_assemble,
            (Param("sections", "json", required=True,
                   description="Object with any of title, summary, steps, expected_vs_actual, skeleton, checklist; "
                               "each is text or the result of a poc_scaffold operation."),),
            ("report", "draft", "markdown", "redaction"),
            {"sections": {
                "title": "Order of another account is returned",
                "summary": "The order endpoint returned an order of the first test account to the second one.",
                "expected_vs_actual": "| Expected behaviour | Observed behaviour |\n| --- | --- |\n"
                                      "| 403 for the second test account | 200 with the order |\n"}}),
        _op("worklog_add", "Add work log entry",
            "Appends offline one entry to an engagement work log, or starts a new log, and seals "
            "it into the integrity chain; returns the updated log; saving it is up to you.",
            _run_worklog_add,
            (Param("log", "json",
                   description="Work log to extend: the 'log' object of an earlier result; leave out to start a new log."),
             Param("program", "string", max_chars=_LABEL_CHARS,
                   description="Programme name; needed, and only used, to start a new log."),
             Param("platform", "string", max_chars=_LABEL_CHARS,
                   description="Platform label of a new log."),
             Param("engagement_id", "string", max_chars=_LABEL_CHARS,
                   description="Your own id for the engagement of a new log."),
             Param("timezone", "string", max_chars=_LABEL_CHARS,
                   description="Plain time zone label of a new log; it is never interpreted."),
             Param("kind", "enum", required=True, choices=tuple(worklog.KINDS),
                   description="What the entry is."),
             Param("title", "string", required=True, max_chars=_LABEL_CHARS * 4,
                   description="One line on what was done or observed (200 characters are kept)."),
             Param("body", "text", max_chars=_BODY_CHARS,
                   description="Details in your words (8,000 characters are kept); no secrets."),
             when,
             Param("target", "string", max_chars=_LABEL_CHARS,
                   description="Free label: a host, an asset name or a feature."),
             Param("tags", "list", description="Short labels, one per line."),
             Param("refs", "list",
                   description="References, one per line; #3 names entry 3 and closes it where the kinds match."),
             Param("duration_minutes", "integer",
                   description="Minutes you state for this step (0 to 1440); never measured.")),
            ("worklog", "notes", "append", "chain"),
            {"log": ex_log, "kind": "result-negative", "title": "Order ids are bound to the session identity",
             "body": "Compared both test accounts by hand; the second one was refused.",
             "when": "2026-01-15T09:30:00+00:00", "target": "api.example.com", "refs": ["#2"],
             "duration_minutes": 25}),
        _op("worklog_amend", "Correct work log entry",
            "Records offline a correction to an earlier work log entry as a new note that "
            "references it, leaving the original untouched; returns the updated log; saving it is up to you.",
            _run_worklog_amend,
            (log,
             Param("seq", "integer", required=True, description="Sequence number of the entry to correct."),
             Param("text", "text", required=True, max_chars=_BODY_CHARS,
                   description="The correction, in your words; no secrets."),
             when),
            ("worklog", "correction", "append", "chain"),
            {"log": ex_log, "seq": 1, "text": "The listing also covered the invoice endpoints.",
             "when": "2026-01-15T09:40:00+00:00"}),
        _op("worklog_render", "Work log as Markdown",
            "Renders a work log offline as Markdown: the whole log, one calendar date or one page "
            "per date for dated files; nothing is written.",
            _run_worklog_render,
            (log,
             Param("date", "string", max_chars=16, description="Only this calendar date (YYYY-MM-DD)."),
             Param("split", "boolean", default=False,
                   description="Return one standalone page per date instead of one text.")),
            ("worklog", "markdown", "daily", "report"), {"log": ex_log, "date": "2026-01-15"}),
        _op("worklog_summary", "Work log summary",
            "Reads a work log offline and returns stated time per target and kind, open todos, "
            "open hypotheses, blocked items and info-level signals about the log itself.",
            _run_worklog_summary,
            (log,
             Param("since", "string", max_chars=_WHEN_CHARS,
                   description="Start of the window (inclusive), ISO 8601 with an offset."),
             Param("until", "string", max_chars=_WHEN_CHARS,
                   description="End of the window (exclusive), ISO 8601 with an offset."),
             Param("infer_gaps", "boolean", default=False,
                   description="Add an estimate for entries without a stated duration; reported separately.")),
            ("worklog", "summary", "time", "open"), {"log": ex_log, "infer_gaps": True}),
        _op("worklog_verify", "Verify work log chain",
            "Recomputes offline the integrity chain of a work log and reports the first link that "
            "does not match; internal consistency only, not a signature.",
            _run_worklog_verify, (log,),
            ("worklog", "integrity", "chain", "verify"), {"log": ex_log}),
        _op("worklog_handoff", "Work log handoff",
            "Writes offline a short Markdown block from a work log on where the work stopped, "
            "what is next and what is blocked; nothing is written.",
            _run_worklog_handoff,
            (log,
             Param("limit", "integer", default=20, description="Maximum rows per section (1 to 200).")),
            ("worklog", "handoff", "resume", "markdown"), {"log": ex_log, "limit": 10}),
    ]
