"""Toolkit operations that assemble PoC and report material for a verified finding.

These operations wrap the wave-A proof-of-concept modules so the local API, the
CLI, the web UI and the agent tools can reach them through the one registry:

Group ``reqlab``:

* ``raven.reqlab.http_poc``: the redacted, numbered HTTP reproduction section for
  a web finding the researcher captured and verified by hand.

Group ``reportkit``:

* ``raven.reportkit.foundry_poc``: a local ``forge-std`` test scaffold (comments
  and ``TODO`` markers) for a smart-contract finding class, plus the catalogue of
  classes and the pre-submission checklist.
* ``raven.reportkit.impact_statement``: the attacker-capability sentence, the
  bounded impact statement, a suggested CVSS 3.1 starting vector and neutral
  remediation directions.
* ``raven.reportkit.poc_builder``: one assembled PoC package from a single
  finding (reproduction + proof + impact + CVSS).
* ``raven.reportkit.report_builder``: a full report DRAFT in the fixed section
  order (summary, steps, affected functions, attacker capability, impact,
  remediation).

Contract of every operation in this module:

* It is OFFLINE and pure: stdlib plus ``raven`` only. Nothing is stored, sent,
  fetched, run, compiled, deployed or broadcast. Each operation reorganises a
  finding the researcher ALREADY reproduced by hand, against an authorised,
  in-scope target, inside a program's rules; it decides nothing and adds no
  "vulnerable"/"exploitable" verdict of its own.
* The clock is never read from the system. A timestamp comes only from the
  ``when`` parameter or, when that is absent, the injected ``ctx.now`` written as
  UTC; with neither, the time is simply left out (the wrapped modules render an
  absent fact as "to be confirmed"). No time is invented.
* ``ctx.scope`` is only READ, and only by the operations whose wrapped function
  takes a scope (the HTTP reproduction, the PoC package and the report draft),
  where it is used to FILTER or LABEL. A scope is never built, widened or edited
  from parameters. A context scope that is not a ``raven.scope.Scope`` is refused
  (``operation_failed``), not skipped.
* ``json``-typed parameters arrive pre-parsed by the registry, which ignores a
  ``max_chars`` on them. Each is re-capped here by the module constants / a size
  or count budget, in the same style as ``ops_hunt_report`` (``_INPUT_BUDGET``
  for a finding, a count cap for imports). A result that would not fit
  ``_RESULT_BUDGET`` is refused as a whole, so a section, package or report is
  never returned cut.
* Redaction is done by the wrapped modules on the way in (pattern based, best
  effort; see their docstrings). This module does not weaken it and adds no raw
  value of its own. No operation emits a command line that sends a request, a
  forbidden broadcast cheatcode token (``vm.broadcast`` / ``vm.startBroadcast``
  / ``vm.stopBroadcast``) or a recognisable secret: the Foundry scaffold's
  attack steps stay as ``TODO`` markers and the wrapped guards re-check the text.
* Wording stays neutral. A fact the finding does not supply is reported by the
  wrapped module as "to be confirmed", never guessed.
"""
from __future__ import annotations

import json
import math
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from raven.reportkit import foundry_poc, impact_statement, poc_builder, report_builder
from raven.reqlab import http_poc
from raven.scope import Scope

from . import OpContext, Operation, Param, ToolkitError

__all__ = ["operations"]

_REQLAB = "reqlab"
_REPORTKIT = "reportkit"

_INPUT_BUDGET = 2_000_000            # serialized characters of a finding accepted
_RESULT_BUDGET = 1_500_000          # serialized characters of a returned result
_WHEN_CHARS = 64
_LABEL_CHARS = 200
_POC_CHARS = 200_000                # a researcher-supplied PoC body passed to the report
_MAX_LIST = 100                     # entries of a short list parameter

_STYLES = tuple(http_poc.STYLES)
_FOUNDRY_CLASSES = tuple(foundry_poc.CLASSES)

_HTTP_NOTE = ("Draft reproduction section for a finding you verified by hand; credentials are "
              "redacted by the module and out-of-scope hosts are left out. Nothing was sent or "
              "run. Review it before any submission.")
_FOUNDRY_NOTE = ("Local text scaffold only: nothing was compiled, run, forked or broadcast, and the "
                 "attack steps stay as TODO markers for you to fill in. Run it yourself with "
                 "`forge test` on a node you are allowed to use.")
_CATALOGUE_NOTE = ("The built-in Foundry PoC classes and the local checklist, read from the module; "
                   "no target data is involved, and a class is not a statement about any target.")
_IMPACT_NOTE = ("Impact section drawn only from the finding's own fields; absent facts are left as "
                "'to be confirmed'. The CVSS vector is a starting point, not an authoritative score.")
_PACKAGE_NOTE = ("Draft PoC package for you to review before any submission; nothing was sent, run, "
                 "compiled or deployed. The reproduction and impact come from your verified finding.")
_REPORT_NOTE = ("Draft report for you to review and submit by hand; nothing was sent, run, compiled "
                "or submitted. The wording is neutral and describes only your verified finding.")


# --------------------------------------------------------------------------- shared helpers

def _scope(ctx: OpContext) -> Optional[Scope]:
    """The active scope, read only; a context scope that is not a Scope is refused."""
    scope = getattr(ctx, "scope", None)
    if scope is None:
        return None
    if not isinstance(scope, Scope):
        # Filtering without the check would show hosts the workspace may exclude.
        raise ToolkitError("the workspace scope is not usable, so nothing was rendered", "operation_failed")
    return scope


def _when(params: Mapping[str, Any], ctx: OpContext) -> Optional[str]:
    """A timestamp from ``when``, else the injected clock as UTC ISO text, else None.

    Never the system clock. The wrapped modules treat ``None`` as "no time stated".
    """
    when = params.get("when")
    if isinstance(when, str) and when.strip():
        return when.strip()
    now = getattr(ctx, "now", None)
    if now is None or isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
        return None
    try:
        moment = datetime.fromtimestamp(int(now), timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None
    return moment.isoformat(timespec="seconds")


def _finding(params: Mapping[str, Any], name: str = "finding") -> Dict[str, Any]:
    """The finding object, re-capped by serialized size (the registry ignores json max_chars)."""
    value = params.get(name)
    if not isinstance(value, Mapping):
        raise ToolkitError(f"parameter {name!r} must be a finding object with a 'class' or 'finding_class'")
    size = len(json.dumps(value, ensure_ascii=False, default=str))
    if size > _INPUT_BUDGET:
        raise ToolkitError(
            f"the finding is too large to process ({size} characters, limit {_INPUT_BUDGET}); "
            "trim the captured requests or evidence", "too_large")
    return dict(value)


def _short_list(params: Mapping[str, Any], name: str) -> List[str]:
    values = params.get(name)
    if values is None:
        return []
    if not isinstance(values, list) or len(values) > _MAX_LIST:
        raise ToolkitError(f"parameter {name!r} holds at most {_MAX_LIST} entries")
    return values


def _fits(value: Dict[str, Any]) -> Dict[str, Any]:
    """Refuse a result the registry would have to cut; a cut PoC or report is useless."""
    size = len(json.dumps(value, ensure_ascii=False, default=str))
    if size > _RESULT_BUDGET:
        raise ToolkitError(
            f"the result is too large to return through the toolkit ({size} characters, limit "
            f"{_RESULT_BUDGET}); reduce the finding and try again", "too_large")
    return value


def _assert_clean(text: str) -> None:
    """Defence in depth: the wrapped modules guard, but never return a forbidden token."""
    for token in foundry_poc.FORBIDDEN_TOKENS:
        if token in text:
            raise ToolkitError("the generated text contained a forbidden broadcast token", "operation_failed")


# --------------------------------------------------------------------------- run functions

def _run_assemble_http(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    finding = _finding(params)
    scope = _scope(ctx)
    placeholders = params.get("placeholders")
    if placeholders is not None and not isinstance(placeholders, Mapping):
        raise ToolkitError("parameter 'placeholders' must be an object of identity label to description")
    known = _short_list(params, "known_secrets")
    section = http_poc.assemble_http_poc(
        finding, scope=scope, style=params.get("style") or "raw",
        placeholders=placeholders or None, known_secrets=known or None)
    out = section.to_dict()
    _assert_clean(out.get("text", ""))
    out["sent"] = False
    out["note"] = _HTTP_NOTE
    return _fits(out)


def _run_foundry_scaffold(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    kwargs: Dict[str, Any] = {
        "contract": params.get("contract") or "TargetContract",
        "test_name": params.get("test_name") or "",
        "fork": bool(params.get("fork")),
        "solidity_version": params.get("solidity_version") or "^0.8.20",
        "target_function": params.get("target_function") or "",
    }
    imports = params.get("imports")
    if imports is not None:
        if isinstance(imports, list) and len(imports) > foundry_poc.MAX_IMPORTS:
            raise ToolkitError(
                f"parameter 'imports' holds at most {foundry_poc.MAX_IMPORTS} entries", "too_large")
        kwargs["imports"] = imports
    actors = _short_list(params, "actors")
    if actors:
        kwargs["actors"] = actors
    notes = _short_list(params, "notes")
    if notes:
        kwargs["notes"] = notes
    result = foundry_poc.foundry_poc(params["klass"], **kwargs)
    out = result.to_dict()
    _assert_clean(out.get("text", ""))
    out["sent"] = False
    out["note"] = _FOUNDRY_NOTE
    return _fits(out)


def _run_foundry_catalogue(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    classes = [{"klass": name, "description": desc} for name, desc in foundry_poc.list_classes()]
    return {
        "measured": "The built-in Foundry PoC classes and the local proof-of-concept checklist, "
                    "read from the module; no target data is involved.",
        "count": len(classes),
        "classes": classes,
        "checklist": list(foundry_poc.checklist()),
        "forbidden_tokens": list(foundry_poc.FORBIDDEN_TOKENS),
        "note": _CATALOGUE_NOTE,
    }


def _run_impact(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    finding = _finding(params)
    statement = impact_statement.impact_statement(finding)
    capability = impact_statement.attacker_capability(finding)
    cvss = impact_statement.suggest_cvss(finding)
    remediation = impact_statement.remediation_outline(finding)
    out = {
        "finding_class": statement.finding_class,
        "capability": capability,
        "impact": statement.to_dict(),
        "cvss": cvss.to_dict(),
        "remediation": remediation.to_dict(),
        "sent": False,
        "note": _IMPACT_NOTE,
    }
    return _fits(out)


def _run_build_package(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    finding = _finding(params)
    scope = _scope(ctx)
    package = poc_builder.build_poc_package(
        finding, scope=scope, now=_when(params, ctx), style=params.get("style") or "raw")
    out = package.to_dict()
    _assert_clean(out.get("markdown", ""))
    out["sent"] = False
    out["note"] = _PACKAGE_NOTE
    return _fits(out)


def _run_build_report(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    finding = _finding(params)
    scope = _scope(ctx)
    poc = params.get("poc")
    draft = report_builder.build_report(
        finding, poc=(poc if isinstance(poc, str) and poc.strip() else None),
        scope=scope, now=_when(params, ctx))
    out = draft.to_dict()
    _assert_clean(out.get("markdown", ""))
    out["sent"] = False
    out["note"] = _REPORT_NOTE
    return _fits(out)


# --------------------------------------------------------------------------- examples

_EX_WEB_FINDING: Dict[str, Any] = {
    "class": "idor-bola",
    "title": "Order of another account is returned",
    "requests": [
        {"method": "POST", "url": "https://api.example.com/login",
         "headers": {"Content-Type": "application/json"},
         "note": "Sign in as the first test account", "identity": "account A"},
        {"method": "GET", "url": "https://api.example.com/api/orders/1001",
         "headers": {"Cookie": "session=example-session-value", "Accept": "application/json"},
         "note": "Read the first account's order while signed in as the second",
         "identity": "account B", "essential": True, "proving": True,
         "response": {"status": 200, "headers": {"Content-Type": "application/json"},
                      "body": "{\"email\": \"owner@example.com\", \"order_total\": 42}"}},
    ],
    "evidence_fields": ["email", "order_total"],
    "attacker_identity": "account B",
    "owner_identity": "account A",
    "pre_access": "a normal, low-privileged account",
    "asset": "the /api/orders endpoint",
    "identifier_sequential": True,
    "ownership_checked": False,
    "observed_effect": "The response for the second account contained the first account's order.",
}

_EX_IMPACT_FINDING: Dict[str, Any] = {
    "finding_class": "idor-bola",
    "pre_access": "a normal account",
    "asset": "the /api/orders endpoint",
    "identifier_sequential": True,
    "ownership_checked": False,
    "observed_effect": "The response returned another account's order fields.",
    "preconditions": ["Two separate test accounts you control."],
}

_EX_FOUNDRY: Dict[str, Any] = {
    "klass": "reentrancy",
    "contract": "Vault",
    "target_function": "withdraw",
    "actors": ["attacker", "victim"],
    "notes": ["Commit under review: see the report"],
}

_EX_REPORT_FINDING: Dict[str, Any] = {
    "finding_class": "idor-bola",
    "title": "IDOR on the order endpoint",
    "summary": "Changing the order id returns another account's order.",
    "pre_access": "a normal account",
    "asset": "the /api/orders endpoint",
    "identifier_sequential": True,
    "ownership_checked": False,
    "observed_effect": "The response contained another account's order fields.",
    "steps": [
        "Sign in as the first test account",
        "Request the second account's order id",
        "Observe the second account's order in the response",
    ],
    "affected_functions": [
        {"file": "app/controllers/orders.py", "symbol": "show", "line": 142,
         "note": "no owner check"},
    ],
}


# --------------------------------------------------------------------------- registry entries

def _op(group: str, name: str, title: str, summary: str,
        run: Callable[[Dict[str, Any], OpContext], Any], params: Tuple[Param, ...],
        tags: Tuple[str, ...], example: Mapping[str, Any]) -> Operation:
    return Operation(id=f"{group}.{name}", title=title, summary=summary, run=run, params=params,
                     returns="json", tags=tags, example=example)


def operations() -> List[Operation]:
    """The operations of this module, in a stable order."""
    finding = Param("finding", "json", required=True,
                    description="The hand-verified finding object (its 'class'/'finding_class' and the "
                                "fields the wrapped module reads); nothing is sent or run.")
    style = Param("style", "enum", default="raw", choices=_STYLES,
                  description="raw: redacted raw-HTTP steps; curl: the same steps rendered as curl text "
                              "(both are offline text, nothing is sent).")
    when = Param("when", "string", max_chars=_WHEN_CHARS,
                 description="Timestamp to record as ISO 8601 with an offset; without it the context "
                             "clock is used (UTC), and with neither the time is left as to be confirmed.")
    return [
        _op(_REQLAB, "poc_assemble_http", "HTTP reproduction PoC section",
            "Assembles offline a redacted Markdown PoC section (preconditions, numbered reproduction, "
            "proof and expected versus observed) from a web finding you verified by hand; out-of-scope "
            "hosts are left out and nothing is sent or run.",
            _run_assemble_http,
            (finding, style,
             Param("placeholders", "json",
                   description="Object of identity label to a short description of that test account, "
                               "for the legend."),
             Param("known_secrets", "list",
                   description="Extra literal values to mask wherever they appear; one per line.")),
            ("report", "http", "reproduction", "redaction"),
            {"finding": _EX_WEB_FINDING}),
        _op(_REPORTKIT, "poc_foundry_scaffold", "Foundry PoC test scaffold",
            "Writes offline a local forge-std test scaffold for one smart-contract finding class; the "
            "test body is section comments and TODO markers, and nothing is compiled, run or broadcast.",
            _run_foundry_scaffold,
            (Param("klass", "enum", required=True, choices=_FOUNDRY_CLASSES,
                   description="The smart-contract finding class to scaffold; see the catalogue operation."),
             Param("contract", "string", default="TargetContract", max_chars=64,
                   description="Name of the in-scope contract, a plain identifier."),
             Param("test_name", "string", max_chars=64,
                   description="Name of the test function; empty gives test_poc."),
             Param("fork", "boolean", default=False,
                   description="Add the local fork set-up with its notice that nothing may be broadcast."),
             Param("solidity_version", "string", default="^0.8.20", max_chars=40,
                   description="Pragma version, such as ^0.8.20 or >=0.8.0 <0.9.0."),
             Param("target_function", "string", max_chars=64,
                   description="The function you verified, a plain identifier; shown in a TODO comment."),
             Param("imports", "json",
                   description="Import paths ending in .sol, or {path, symbols} objects; a list."),
             Param("actors", "list",
                   description="Actor names for makeAddr (1 to 8); empty keeps the module default."),
             Param("notes", "list", description="Single-line comment lines for the file header.")),
            ("report", "foundry", "scaffold", "solidity"),
            dict(_EX_FOUNDRY)),
        _op(_REPORTKIT, "poc_foundry_catalogue", "Foundry PoC class catalogue",
            "Lists offline the built-in Foundry scaffold classes with their neutral descriptions and "
            "the local proof-of-concept checklist; no target data is involved.",
            _run_foundry_catalogue, (),
            ("report", "foundry", "catalogue", "checklist"),
            {}),
        _op(_REPORTKIT, "poc_impact", "Impact statement and CVSS",
            "Builds offline the impact section for a finding: the attacker-capability sentence, who is "
            "affected, a bounded worst case, a suggested CVSS 3.1 starting vector and neutral remediation.",
            _run_impact, (finding,),
            ("report", "impact", "cvss", "remediation"),
            {"finding": _EX_IMPACT_FINDING}),
        _op(_REPORTKIT, "poc_build_package", "Full PoC package",
            "Assembles offline one PoC package from a single verified finding: the reproduction, the "
            "proof, the impact statement and a suggested CVSS; nothing is sent, run or compiled.",
            _run_build_package, (finding, style, when),
            ("report", "poc", "package", "cvss"),
            {"finding": _EX_WEB_FINDING}),
        _op(_REPORTKIT, "poc_build_report", "Full report draft",
            "Assembles offline a full report draft in the fixed order (summary, steps, affected "
            "functions, attacker capability, impact, remediation); a draft to review and submit by hand.",
            _run_build_report,
            (finding,
             Param("poc", "text", max_chars=_POC_CHARS,
                   description="Optional reproduction text (Markdown) to use for the steps section; "
                               "empty uses the finding's own 'steps'."),
             when),
            ("report", "draft", "markdown", "submission"),
            {"finding": _EX_REPORT_FINDING}),
    ]
