"""Remediation-retest plan for a finding the researcher already verified.

Purpose
    The researcher has reproduced a finding by hand, inside an authorised and
    in-scope program, and has reported it (or is about to). When the vendor
    later claims a fix, the researcher needs to retest it. This module turns the
    finding's own fields into a structured, offline retest plan:

    * **preconditions** -- the accounts and starting state a retest needs;
    * **retest steps** -- a neutral procedure that re-runs the ORIGINAL
      reproduction the researcher supplied, step for step, adding nothing;
    * **expected result** -- what a working fix looks like versus a fix that did
      not take, phrased as outcomes to confirm, never as verdicts;
    * **regression checks** -- the near variants and sibling components worth
      re-checking so the fix is not just local;
    * **a sign-off checklist** -- fixed / partially fixed / not fixed, with a
      notes slot for the researcher to complete after retesting.

    ``retest_plan`` builds the plan; ``retest_signals`` turns it into bounded
    review signals about what the plan still needs.

Golden rule
    Signals are review priorities for a human, never verdicts. Nothing here says
    a finding is real, or that a fix works or fails; the sign-off is the
    researcher's to complete by hand.

Limits
    * Pure text/data transform. Nothing is sent, fetched, run, compiled or
      stored, and no clock or environment is read.
    * The retest steps reuse ONLY the reproduction the researcher supplied. No
      new step, input, URL, identifier or payload is invented anywhere -- the
      researcher's recorded steps are echoed back, redacted and clipped, as the
      material to repeat.
    * The expected-result and regression wording is keyed off the weakness label
      by a small, neutral keyword table; it describes outcomes to look for, not
      how to attack. An unrecognised class falls back to generic wording.
    * Credentials are redacted with the pattern-based helpers of
      ``raven.reportkit.templates``; redaction is best effort, so read the text
      before sharing it.
    * Input is treated as hostile and bounded: the number of steps, affected
      components and accounts, and the characters per field, are capped; anything
      past a cap is dropped and recorded with a ``retest_plan.input-truncated``
      signal.
    * Missing inputs do not raise. A field that was not supplied becomes a
      clearly-marked "to be provided" slot so the plan is still usable.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional

from raven.analyzers.base import Signal, bound, clip, sort_signals
from raven.reportkit.templates import redact_evidence

__all__ = [
    "SOURCE",
    "KINDS",
    "TARGET_KINDS",
    "SIGNOFF_OPTIONS",
    "MAX_STEPS",
    "MAX_STEP_CHARS",
    "MAX_AFFECTED",
    "MAX_AFFECTED_CHARS",
    "MAX_ACCOUNTS",
    "MAX_ACCOUNT_CHARS",
    "MAX_TITLE_CHARS",
    "MAX_WEAKNESS_CHARS",
    "MAX_FIX_SUMMARY_CHARS",
    "MAX_OUTPUT_CHARS",
    "RetestFinding",
    "RetestPlan",
    "retest_plan",
    "retest_signals",
]

SOURCE = "retest_plan"

# Every <id>.* kind this module can emit, for operation wiring.
KINDS = (
    "retest_plan.prepared",
    "retest_plan.inputs-incomplete",
    "retest_plan.input-truncated",
)

TARGET_KINDS = ("web", "api", "mobile", "smart-contract")
SIGNOFF_OPTIONS = ("fixed", "partially fixed", "not fixed")

# --------------------------------------------------------------------------- caps
MAX_STEPS = 60
MAX_STEP_CHARS = 2_000
MAX_AFFECTED = 40
MAX_AFFECTED_CHARS = 400
MAX_ACCOUNTS = 20
MAX_ACCOUNT_CHARS = 300
MAX_TITLE_CHARS = 200
MAX_WEAKNESS_CHARS = 200
MAX_FIX_SUMMARY_CHARS = 2_000
MAX_OUTPUT_CHARS = 400_000
MAX_NOTES = 50
MAX_SIGNALS = 20
_MAX_SCAN_ITEMS = 400          # most raw list/line items looked at before capping

_TO_BE_PROVIDED = "to be provided"

# --------------------------------------------------------------------------- patterns
_UNSAFE_CHARS_RE = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\ud800-\udfff]"
)
_MD_SPECIAL_RE = re.compile(r"([\\`*_\[\]<>|~&])")
_NON_WORD_RE = re.compile(r"[^a-z0-9]+")
_STEP_SPLIT_RE = re.compile(r"[\r\n]+")
_ITEM_SPLIT_RE = re.compile(r"[\r\n,]+")

# Banned wording: a retest plan states outcomes to confirm, never verdicts.
_BANNED = ("vulnerable", "exploitable")


# --------------------------------------------------------------------------- text helpers

def _clean(text: str) -> str:
    return _UNSAFE_CHARS_RE.sub("", text.replace("\r\n", "\n").replace("\r", "\n"))


def _md_escape(text: str) -> str:
    return _MD_SPECIAL_RE.sub(r"\\\1", text)


def _line(value: Any, limit: int) -> tuple:
    """Bounded, redacted, single-line text for ``value``; returns ``(text, over)``."""
    raw = bound(value, max(limit * 4, 1_024))
    over = len(str(value)) > limit
    redacted = redact_evidence(_clean(raw))[0]
    return clip(redacted, limit), over


def _items(value: Any, split_re: "re.Pattern", max_count: int, max_chars: int) -> tuple:
    """A bounded list of clean strings; returns ``(items, dropped, any_over)``.

    A string is split into items; a list/tuple/set is taken element-wise. Empty
    items are discarded. ``dropped`` counts how many non-empty items beyond the
    cap were discarded (bounded), ``any_over`` is true if any item was clipped.
    """
    if value is None:
        return [], 0, False
    if isinstance(value, (str, bytes, bytearray)):
        raw = split_re.split(bound(value, max_count * max_chars + 1_000))
    elif isinstance(value, (set, frozenset)):
        raw = sorted((str(item) for item in value), key=lambda item: item)
    elif isinstance(value, (list, tuple)):
        raw = list(value)
    else:
        raw = [value]
    raw = raw[: _MAX_SCAN_ITEMS + 1]
    cleaned = []
    any_over = False
    for item in raw:
        text, over = _line(item, max_chars)
        any_over = any_over or over
        text = text.strip()
        if text:
            cleaned.append(text)
    dropped = max(0, len(cleaned) - max_count)
    return cleaned[:max_count], dropped, any_over


def _field(value: Any, limit: int) -> tuple:
    """One prose field, markdown-escaped; returns ``(text, over)``."""
    text, over = _line(value, limit)
    return _md_escape(text), over


def _norm(text: str) -> str:
    return _NON_WORD_RE.sub(" ", text.lower()).strip()


# --------------------------------------------------------------------------- class wording

# (keywords, outcome-to-confirm). First match wins. These describe what a working
# fix looks like; none is a payload or an attack instruction.
_FIXED_BY_CLASS = (
    (("reentran", "oracle", "overflow", "underflow", "signature replay",
      "uninitial", "smart contract", "solidity", "on chain", "onchain"),
     "the state or balance change recorded in the original steps no longer occurs when "
     "they are replayed on a local instance or fork"),
    (("idor", "bola", "object reference", "object level", "access control",
      "authoriz", "authorisation", "bfla", "broken object", "privilege", "forbidden",
      "unauthor"),
     "the request is refused, or the other account's object is no longer returned, when "
     "the recorded steps are replayed"),
    (("ssrf", "server side request"),
     "the server no longer issues the request to the destination recorded in the "
     "original steps"),
    (("open redirect", "redirect"),
     "the redirect to an external destination is refused or limited to allowed destinations"),
    (("xss", "cross site scripting", "html injection", "injection", "script"),
     "the input recorded in the original steps is now encoded or rejected and no longer "
     "runs as script"),
    (("disclos", "exposure", "leak", "sensitive data", "excessive data"),
     "the fields that were previously returned are no longer present in the response"),
    (("csrf", "cross site request forgery"),
     "the cross-origin request recorded in the original steps is now rejected, for example "
     "because an anti-CSRF token is required"),
)
_FIXED_DEFAULT = "the behaviour recorded in the original steps no longer occurs"
_NOT_FIXED = (
    "the behaviour recorded in the original steps still occurs: the observed response matches "
    "the original observation. If it occurs only in part, or only on some of the affected "
    "components, record 'partially fixed' and note which."
)

_ACCESS_TOKENS = (
    "idor", "bola", "access control", "authoriz", "authorisation", "bfla",
    "broken object", "object reference", "object level", "privilege", "unauthor",
    "forbidden",
)
_CONTRACT_TOKENS = (
    "reentran", "solidity", "smart contract", "on chain", "onchain", "oracle",
    "overflow", "underflow", "signature replay", "uninitial", "foundry", "proxy",
)

_CLEAN_SESSION = {
    "web": "a clean browser session with no cookies or storage left from the original test "
           "(a fresh browser profile)",
    "api": "a fresh set of credentials or tokens, with no session reused from the original test",
    "mobile": "a fresh install or cleared app data, signed in anew",
    "smart-contract": "a clean checkout at the stated commit and a fresh local chain or fork, "
                      "with no state left from the original test",
    "": "a clean starting state with nothing left over from the original test",
}

_SIGNOFF_CHECKLIST = (
    "The retest used the build, version or commit the fix is said to be in.",
    "The retest started from the clean state above and used only the recorded steps.",
    "The step that previously demonstrated the behaviour was re-run and its response recorded.",
    "The regression checks below were run on the near variants.",
    "No new input or payload was introduced during the retest.",
)

_STATIC_NOTES = (
    "Advice and a checklist for the researcher to run by hand; this tool sends, runs and stores nothing.",
    "The retest steps reuse only the reproduction the researcher supplied; no new steps, inputs or "
    "payloads were added.",
    "Nothing here is a verdict on whether the fix works; the sign-off is the researcher's to complete "
    "after retesting.",
    "Redaction of the quoted text is pattern based and best effort; read it before sharing.",
)


# --------------------------------------------------------------------------- input

@dataclass(frozen=True)
class RetestFinding:
    """A verified finding, as the researcher supplies it for a retest plan.

    Every field is optional; a missing field becomes a "to be provided" slot.

    * ``title`` -- the report title.
    * ``weakness`` -- the weakness class or taxonomy label (free text, e.g. a CWE
      name); it only tunes the neutral expected-result and regression wording.
    * ``affected`` -- the endpoints or functions the finding touches (a string, or
      a list of strings).
    * ``original_steps`` -- the reproduction steps the researcher already wrote
      (a string with one step per line, or a list of strings). These are reused;
      nothing is invented from them.
    * ``test_accounts`` -- accounts or starting state the original test needed.
    * ``target_kind`` -- one of ``TARGET_KINDS`` (web, api, mobile,
      smart-contract); anything else is treated as generic.
    * ``fix_summary`` -- what the vendor says they changed (optional, echoed
      redacted for context only).
    """

    title: Any = ""
    weakness: Any = ""
    affected: Any = ()
    original_steps: Any = ()
    test_accounts: Any = ()
    target_kind: Any = ""
    fix_summary: Any = ""

    def to_dict(self) -> dict:
        return {
            "title": self.title,
            "weakness": self.weakness,
            "affected": self.affected,
            "original_steps": self.original_steps,
            "test_accounts": self.test_accounts,
            "target_kind": self.target_kind,
            "fix_summary": self.fix_summary,
        }


def _read(finding: Any) -> dict:
    """Raw fields of the finding, tolerating a dataclass, mapping, string or junk."""
    if isinstance(finding, RetestFinding):
        return finding.to_dict()
    if isinstance(finding, Mapping):
        return dict(finding)
    if isinstance(finding, str):
        return {"title": finding}
    return {}


def _target_kind(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    key = value[:40].strip().lower().replace("_", "-").replace(" ", "-")
    return key if key in TARGET_KINDS else ""


# --------------------------------------------------------------------------- result

@dataclass(frozen=True)
class RetestPlan:
    """A remediation-retest plan, as structured data and as Markdown.

    ``str(plan)`` is the Markdown. ``inputs_complete`` is false when a required
    input (the recorded steps or the affected components) was not supplied, so
    the plan carries "to be provided" slots.
    """

    title: str
    weakness: str
    target_kind: str
    fix_summary: str
    preconditions: tuple = ()
    retest_steps: tuple = ()
    recorded_steps: tuple = ()
    expected_if_fixed: str = ""
    expected_if_not_fixed: str = ""
    regression_checks: tuple = ()
    signoff: dict = field(default_factory=dict)
    notes: tuple = ()
    inputs_complete: bool = False
    truncated: bool = False
    measured: dict = field(default_factory=dict)
    markdown: str = ""

    def __str__(self) -> str:
        return self.markdown

    def to_dict(self) -> dict:
        return {
            "title": self.title,
            "weakness": self.weakness,
            "target_kind": self.target_kind,
            "fix_summary": self.fix_summary,
            "preconditions": list(self.preconditions),
            "retest_steps": list(self.retest_steps),
            "recorded_steps": list(self.recorded_steps),
            "expected_if_fixed": self.expected_if_fixed,
            "expected_if_not_fixed": self.expected_if_not_fixed,
            "regression_checks": list(self.regression_checks),
            "signoff": dict(self.signoff),
            "notes": list(self.notes),
            "inputs_complete": self.inputs_complete,
            "truncated": self.truncated,
            "measured": dict(self.measured),
            "markdown": self.markdown,
        }


def _unique(items: list) -> tuple:
    seen: dict = {}
    for item in items:
        seen.setdefault(item, None)
    return tuple(list(seen)[:MAX_NOTES])


def _expected_if_fixed(classify: str) -> str:
    for keywords, phrase in _FIXED_BY_CLASS:
        if any(word in classify for word in keywords):
            return phrase
    return _FIXED_DEFAULT


def _markdown(plan: dict) -> str:
    lines = [
        "# Remediation retest plan",
        "> advice only -- nothing was submitted, sent or run",
        "",
        f"Finding: {plan['title'] or _TO_BE_PROVIDED}",
        f"Weakness: {plan['weakness'] or _TO_BE_PROVIDED}",
    ]
    if plan["fix_summary"]:
        lines.append(f"Fix as described by the vendor: {plan['fix_summary']}")
    lines += ["", "## Preconditions", ""]
    lines += [f"- {item}" for item in plan["preconditions"]]

    lines += ["", "## Retest steps", ""]
    for number, step in enumerate(plan["retest_steps"], start=1):
        lines.append(f"{number}. {step}")
        if step is plan["_recorded_anchor"]:
            if plan["recorded_steps"]:
                lines.append("")
                lines.append("   Original reproduction as recorded (reused, not modified):")
                lines.append("")
                for inner, recorded in enumerate(plan["recorded_steps"], start=1):
                    lines.append(f"   {inner}. {recorded}")
                lines.append("")
            else:
                lines.append(f"   ({_TO_BE_PROVIDED}: the recorded steps were not supplied -- "
                             "add them here before retesting.)")

    lines += ["", "## Expected result", ""]
    lines.append(f"- If the fix works: {plan['expected_if_fixed']}.")
    lines.append(f"- If the fix does not work, or works only in part: {plan['expected_if_not_fixed']}")

    lines += ["", "## Regression checks", ""]
    lines += [f"- {item}" for item in plan["regression_checks"]]

    lines += ["", "## Sign-off", ""]
    lines += [f"- [ ] {item}" for item in plan["signoff"]["checklist"]]
    lines.append("")
    verdict = "  ".join(f"[ ] {option}" for option in plan["signoff"]["options"])
    lines.append(f"Verdict: {verdict}")
    lines.append(f"Notes: _{_TO_BE_PROVIDED}_")
    lines.append("")
    return "\n".join(lines)


def retest_plan(finding: Any) -> RetestPlan:
    """Build a remediation-retest plan from a verified finding.

    ``finding`` is a :class:`RetestFinding`, a mapping with its field names, a
    bare string (taken as the title), or anything else (treated as empty). This
    never raises: a field that was not supplied becomes a "to be provided" slot
    and ``inputs_complete`` is set to ``False``.
    """
    data = _read(finding)

    title, title_over = _field(data.get("title", ""), MAX_TITLE_CHARS)
    weakness, weakness_over = _field(data.get("weakness", ""), MAX_WEAKNESS_CHARS)
    fix_summary, fix_over = _field(data.get("fix_summary", ""), MAX_FIX_SUMMARY_CHARS)
    kind = _target_kind(data.get("target_kind", ""))

    affected, affected_dropped, affected_over = _items(
        data.get("affected"), _ITEM_SPLIT_RE, MAX_AFFECTED, MAX_AFFECTED_CHARS)
    recorded, steps_dropped, steps_over = _items(
        data.get("original_steps"), _STEP_SPLIT_RE, MAX_STEPS, MAX_STEP_CHARS)
    accounts, accounts_dropped, accounts_over = _items(
        data.get("test_accounts"), _ITEM_SPLIT_RE, MAX_ACCOUNTS, MAX_ACCOUNT_CHARS)

    affected = [_md_escape(item) for item in affected]
    recorded = [_md_escape(item) for item in recorded]
    accounts = [_md_escape(item) for item in accounts]

    classify = _norm(" ".join([
        str(data.get("weakness", "")), str(data.get("title", "")),
    ])[:4_000])
    is_contract = kind == "smart-contract" or any(t in classify for t in _CONTRACT_TOKENS)
    is_access = any(t in classify for t in _ACCESS_TOKENS)
    clean_session = _CLEAN_SESSION["smart-contract" if is_contract else kind]

    # ---- preconditions
    preconditions = []
    if accounts:
        preconditions += [f"Have ready: {item}" for item in accounts]
    else:
        preconditions.append(
            f"Test accounts or starting state: {_TO_BE_PROVIDED} -- list the accounts and state "
            "the original reproduction needed.")
    preconditions.append(f"Set up {clean_session}.")
    if is_access:
        preconditions.append(
            "The same two accounts or roles used in the original access-control test: one that "
            "should have access and one that should not.")
    preconditions.append(
        "The build, version or commit the fix is said to be in, with its identifier.")

    # ---- retest steps (neutral procedure; the recorded steps are reused, not invented)
    anchor = ("Repeat the original reproduction recorded below, step for step, exactly as it was "
              "captured, adding no new input.")
    retest_steps = [
        "Confirm the environment, build or commit the vendor states contains the fix, and record "
        "that identifier.",
        f"Start from {clean_session}.",
        anchor,
        "Record the response at the step that previously demonstrated the behaviour.",
        "Compare the observed response against the expected results below, then complete the sign-off.",
    ]

    # ---- expected result
    expected_if_fixed = _expected_if_fixed(classify)
    expected_if_not_fixed = _NOT_FIXED

    # ---- regression checks
    regression = []
    if is_contract:
        regression += [
            "Re-check other functions that share the same modifier, role or code path as the "
            "affected one.",
            "Re-check the proxy and implementation pair, and any other deployment or chain running "
            "the same contract.",
        ]
    else:
        regression += [
            "Re-run the retest on each affected component below and on its near variants: other "
            "HTTP methods, and batch or bulk forms that reach the same handler.",
            "Check the same parameter or identifier on sibling endpoints that share the handler or "
            "the object type.",
            "Confirm the fix is enforced server-side at every entry point, not only the one in the "
            "recorded steps.",
        ]
    if affected:
        regression += [f"Re-check: {item}, and its near variants." for item in affected]
    else:
        regression.append(
            f"Affected components: {_TO_BE_PROVIDED} -- list the endpoints or functions so their "
            "near variants can be re-checked.")
    if not is_contract:
        regression.append("Re-check any cached, mirrored or CDN copy of the affected response.")

    signoff = {
        "options": list(SIGNOFF_OPTIONS),
        "checklist": list(_SIGNOFF_CHECKLIST),
        "verdict": "",
        "notes": "",
    }

    inputs_complete = bool(recorded) and bool(affected)
    truncated = any((
        title_over, weakness_over, fix_over, affected_over, steps_over, accounts_over,
        affected_dropped, steps_dropped, accounts_dropped,
    ))

    notes = []
    missing = []
    if not recorded:
        missing.append("the original reproduction steps")
    if not affected:
        missing.append("the affected endpoints or functions")
    if not accounts:
        missing.append("the test accounts or starting state")
    if missing:
        notes.append("Not supplied, left as 'to be provided': " + "; ".join(missing) + ".")
    if steps_dropped:
        notes.append(f"More than {MAX_STEPS} reproduction steps were given; the rest were dropped.")
    if affected_dropped:
        notes.append(f"More than {MAX_AFFECTED} affected components were given; the rest were dropped.")
    if accounts_dropped:
        notes.append(f"More than {MAX_ACCOUNTS} accounts were given; the rest were dropped.")
    if any((title_over, weakness_over, fix_over, steps_over, affected_over, accounts_over)):
        notes.append("Some text was longer than its cap and was clipped for display.")
    notes.extend(_STATIC_NOTES)

    plan_data = {
        "title": title,
        "weakness": weakness,
        "fix_summary": fix_summary,
        "preconditions": preconditions,
        "retest_steps": retest_steps,
        "recorded_steps": recorded,
        "expected_if_fixed": expected_if_fixed,
        "expected_if_not_fixed": expected_if_not_fixed,
        "regression_checks": regression,
        "signoff": signoff,
        "_recorded_anchor": anchor,
    }
    markdown = _markdown(plan_data)
    if len(markdown) > MAX_OUTPUT_CHARS:
        truncated = True
        markdown = markdown[:MAX_OUTPUT_CHARS].rstrip() + "\n\n_output cut: size cap reached_\n"

    measured = {
        "target_kind": kind or "generic",
        "steps_recorded": len(recorded),
        "affected": len(affected),
        "accounts": len(accounts),
        "regression_checks": len(regression),
        "access_control": is_access,
        "smart_contract": is_contract,
        "inputs_complete": inputs_complete,
        "characters": len(markdown),
    }

    return RetestPlan(
        title=title,
        weakness=weakness,
        target_kind=kind or "generic",
        fix_summary=fix_summary,
        preconditions=tuple(preconditions),
        retest_steps=tuple(retest_steps),
        recorded_steps=tuple(recorded),
        expected_if_fixed=expected_if_fixed,
        expected_if_not_fixed=expected_if_not_fixed,
        regression_checks=tuple(regression),
        signoff=signoff,
        notes=_unique(notes),
        inputs_complete=inputs_complete,
        truncated=truncated,
        measured=measured,
        markdown=markdown,
    )


# --------------------------------------------------------------------------- signals

def retest_signals(plan: Any) -> list:
    """Bounded, sorted review signals about what the retest plan still needs.

    These describe the plan (prepared, missing inputs, cut output), never the
    target, and say nothing about whether the finding is real or the fix works.
    Accepts a :class:`RetestPlan` or its ``to_dict()`` form; raises
    :class:`ValueError` for any other type.
    """
    if isinstance(plan, RetestPlan):
        data = plan.to_dict()
    elif isinstance(plan, Mapping):
        data = plan
    else:
        raise ValueError("plan must be a RetestPlan or its dict form")

    measured = data.get("measured") if isinstance(data.get("measured"), Mapping) else {}
    inputs_complete = bool(data.get("inputs_complete"))
    signals = [
        Signal(
            analyzer=SOURCE,
            kind="retest_plan.prepared",
            title="Remediation-retest plan prepared for review",
            severity="info",
            confidence=0.3,
            location=str(data.get("target_kind") or measured.get("target_kind") or "generic"),
            detail={
                "note": "Advice only; run the retest and complete the sign-off by hand.",
                "inputs_complete": inputs_complete,
            },
        )
    ]

    if not inputs_complete:
        missing = []
        if not data.get("recorded_steps"):
            missing.append("original reproduction steps")
        if not data.get("affected") and measured.get("affected") in (0, None):
            missing.append("affected endpoints or functions")
        signals.append(Signal(
            analyzer=SOURCE,
            kind="retest_plan.inputs-incomplete",
            title="Required retest inputs are incomplete; the plan has to-be-provided slots",
            severity="low",
            confidence=0.9,
            evidence=clip("; ".join(missing), 160),
            location="inputs",
            detail={"missing": missing},
        ))

    if data.get("truncated") is True:
        signals.append(Signal(
            analyzer=SOURCE,
            kind="retest_plan.input-truncated",
            title="Input was capped; part of what was supplied is not shown in the plan",
            severity="info",
            confidence=1.0,
            location="inputs",
        ))

    return sort_signals(signals)[:MAX_SIGNALS]
