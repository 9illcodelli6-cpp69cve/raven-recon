"""Toolkit operations for three round-15 modules, across two groups.

One module, three thin wrappers that put more offline helpers behind the single
toolkit registry so the local API, the CLI, the web UI and the agent tools all
reach them the same way:

* ``reportkit.wstg_map`` (group ``reportkit``) maps a weakness name or RAVEN
  analyzer kind to the applicable OWASP Web Security Testing Guide (WSTG) test
  id(s), neutral test title(s) and the canonical owasp.org WSTG page URL(s) for
  a report's methodology / testing-reference section
  (:func:`raven.reportkit.wstg_map.wstg_map`). The mapping is a static built-in
  table; an unmatched label is left unmatched and a WSTG id is never invented.
  Like the other ``reportkit`` operations it carries no ``sent`` key.
* ``reqlab.entropy`` (group ``reqlab``) measures the character diversity of one
  value the researcher ALREADY captured -- a session id, a CSRF or reset token --
  and returns length, distinct-character count, Shannon bits/char, estimated
  total bits, the present character classes, a best-fit charset label and a
  neutral descriptive band (:func:`raven.reqlab.entropy_tool.entropy`). It is a
  plain calculator and makes no security claim; the supplied value is never
  echoed, only statistics and a redacted preview leave the tool. Like the other
  ``reqlab`` bench operations it carries no ``sent`` key.
* ``reqlab.uuid_inspect`` (group ``reqlab``) parses one supplied UUID string --
  an object id in a URL, a session or record identifier -- and reports neutral,
  structural facts: whether it is a UUID, its canonical form, version and
  variant, and, for the time-based versions, the UTC instant embedded IN THE
  VALUE (:func:`raven.reqlab.uuid_tool.inspect`). It reads no system clock and
  reports only the presence and bit length of a version-1/6 node field, never
  the raw node. The predictability note is a review note, not a verdict. Like
  the other ``reqlab`` bench operations it carries no ``sent`` key.

Contract of every operation in this module:

* It is OFFLINE and pure: Python standard library plus the ``raven`` package
  only. Nothing is sent, resolved, fetched, run, compiled or broadcast. No file
  is opened; a weakness label, a captured token value and a captured UUID string
  are all data, never paths. No clock or environment is read.
* **Signals are review priorities for a human, never verdicts.** A WSTG citation
  tells a reader which standard test procedure the class is examined under, never
  that a finding is confirmed or that the mapped test is certainly correct; the
  entropy reading is an arithmetic fact about the supplied characters, never a
  claim that a token is guessable; the UUID inspection reports structural facts
  and a review note, never that an identifier is weak. No attack string is ever
  invented; every value handled is the researcher's own captured input, echoed
  clipped and redacted where echoed at all. The wording stays neutral; a fact the
  input does not establish is left to be confirmed by hand.
* None of these operations reads scope; ``ctx`` is accepted and ignored.
* ``text``- and ``string``-typed parameters are re-capped locally through their
  ``max_chars`` cap, set to each wrapped module's own input limit, so oversize
  input is refused with ``too_large`` by the registry rather than silently
  coerced. Each operation refuses a result that would not fit the result budget
  as a whole (``_RESULT_BUDGET``) rather than returning it cut.
* Redaction is the job of each wrapped module (``wstg_map`` echoes only a
  bounded, oversized-token-masked label and emits only well-known public owasp.org
  standards URLs; ``entropy`` never echoes the raw value and carries only a
  redacted preview; ``uuid_inspect`` reports the presence and bit length of a
  node field, never the raw node value); this module does not weaken it and adds
  no raw value of its own. No ``sent`` key is set: the map, entropy and inspect
  operations all follow their group's no-``sent`` convention.
* A missing required parameter is refused with a clear ``ToolkitError`` (through
  the registry's own ``missing_parameter`` check); an empty required string is
  refused with a clear ``ToolkitError``. The three wrapped modules are fully
  defensive and never raise on malformed input, so no error funnel is needed.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List

from raven.reportkit import wstg_map as _wstg_map
from raven.reqlab import entropy_tool as _entropy_tool
from raven.reqlab import uuid_tool as _uuid_tool

from . import OpContext, Operation, Param, ToolkitError, to_jsonable

__all__ = ["operations"]

_REPORTKIT = "reportkit"
_REQLAB = "reqlab"

_RESULT_BUDGET = 1_500_000          # serialized characters of a refused-whole result


# --------------------------------------------------------------------------- shared helpers

def _fit(result: Any, what: str) -> Any:
    """Refuse a result the registry would have to cut; a cut document is worse than an error."""
    plain = to_jsonable(result)
    try:
        size = len(json.dumps(plain, ensure_ascii=False))
    except (TypeError, ValueError):
        return result        # the registry reports a value that is not JSON-safe
    if size > _RESULT_BUDGET:
        raise ToolkitError(
            f"{what} is too large to return in one result (limit {_RESULT_BUDGET} characters); "
            "shorten the input and try again", "too_large")
    return plain


def _require(value: Any, name: str) -> str:
    """A required string parameter as non-empty text; empty is a clear ``ToolkitError``.

    The registry has already coerced the value to ``str`` and enforced the
    ``max_chars`` cap; this guards the empty case the registry lets through.
    """
    text = value if isinstance(value, str) else str(value)
    if not text.strip():
        raise ToolkitError(f"parameter '{name}' must not be empty")
    return text


# --------------------------------------------------------------------------- reportkit.wstg_map

def _run_wstg_map(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Look up the applicable OWASP WSTG test id(s) for a weakness class (a citation aid, not a verdict)."""
    weakness = _require(params["weakness"], "weakness")
    mapping = _wstg_map.wstg_map(weakness)                 # never raises; echoes a redacted label
    return _fit(mapping.to_dict(), "the WSTG mapping")     # reportkit convention: no "sent" key


# --------------------------------------------------------------------------- reqlab.entropy

def _run_entropy(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Measure the character diversity of one supplied value; the value is never echoed. Never raises."""
    value = _require(params["value"], "value")
    result = _entropy_tool.entropy(value)                  # fully defensive; redacts preview only
    return _fit(result.to_dict(), "the entropy result")    # reqlab convention: no "sent" key


# --------------------------------------------------------------------------- reqlab.uuid_inspect

def _run_uuid_inspect(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Report neutral structural facts about one supplied UUID; the raw node is never emitted. Never raises."""
    value = _require(params["value"], "value")
    info = _uuid_tool.inspect(value)                       # fully defensive; reads no clock
    return _fit(info.to_dict(), "the UUID inspection")     # reqlab convention: no "sent" key


# --------------------------------------------------------------------------- examples

# A free-text weakness name to look up in the static WSTG table.
_EX_WSTG = {"weakness": "sql injection"}

# A short, benign opaque token value the researcher captured, to measure for
# character diversity. Nothing crafted; it is echoed only as a redacted preview.
_EX_ENTROPY = {"value": "a1b2c3d4e5f6a7b8c9d0e1f2"}

# A canonical version-4 (random-based) UUID to inspect for structural facts.
_EX_UUID = {"value": "550e8400-e29b-41d4-a716-446655440000"}


# --------------------------------------------------------------------------- catalogue

def operations() -> List[Operation]:
    """The three operations of this module, in a stable order."""
    return [
        Operation(
            id=f"{_REPORTKIT}.wstg_map",
            title="Map a weakness to OWASP WSTG",
            summary=("Maps a weakness name or RAVEN analyzer kind offline, from a static built-in "
                     "table, to the applicable OWASP Web Security Testing Guide (WSTG) test id(s) "
                     "with neutral test titles and the canonical owasp.org WSTG page URL(s) for a "
                     "report's methodology / testing-reference section. A citation tells a reader "
                     "which standard test procedure the class is examined under, never that a "
                     "finding is confirmed; an unmatched label is left for a manual test id. "
                     "Nothing is sent, fetched or run."),
            run=_run_wstg_map,
            params=(
                Param("weakness", "string", required=True, max_chars=_wstg_map.MAX_INPUT_CHARS,
                      description="A weakness name (for example 'sql injection' or 'dom xss') or a "
                                  "RAVEN analyzer kind (for example 'ssrf.surface' or 'xss'); "
                                  "synonyms, dots/underscores and an analyzer-kind prefix are "
                                  "normalised."),
            ),
            returns="json",
            tags=("wstg", "owasp", "methodology", "report"),
            example=_EX_WSTG,
        ),
        Operation(
            id=f"{_REQLAB}.entropy",
            title="Measure value diversity",
            summary=("Measures the character diversity of one supplied value the researcher already "
                     "captured (a session id, a CSRF or reset token) offline and returns its "
                     "length, distinct-character count, Shannon bits/char, estimated total bits, "
                     "the present character classes, a best-fit charset label and a neutral "
                     "descriptive band. It is a plain calculator and makes no security claim; the "
                     "value is never echoed, only statistics and a redacted preview leave the tool. "
                     "Nothing is sent."),
            run=_run_entropy,
            params=(
                Param("value", "string", required=True, max_chars=_entropy_tool.MAX,
                      description="A captured token-like value to measure (a session id, CSRF or "
                                  f"reset token); the first {_entropy_tool.MAX} characters are "
                                  "measured. The value itself is never echoed back."),
            ),
            returns="json",
            tags=("entropy", "token", "diversity", "inspector"),
            example=_EX_ENTROPY,
        ),
        Operation(
            id=f"{_REQLAB}.uuid_inspect",
            title="Inspect a UUID",
            summary=("Parses one supplied UUID string the researcher already captured (an object id "
                     "in a URL, a session or record identifier) offline and reports neutral, "
                     "structural facts: whether it is a UUID, its canonical form, version and "
                     "variant, and, for the time-based versions, the UTC instant embedded in the "
                     "value. It reads no system clock and reports only the presence and bit length "
                     "of a version-1/6 node field, never the raw node. The predictability note is a "
                     "review note for a human to check, never a verdict. Nothing is sent."),
            run=_run_uuid_inspect,
            params=(
                Param("value", "string", required=True, max_chars=_uuid_tool.MAX_INPUT,
                      description="A UUID string: the canonical 8-4-4-4-12 form, a bare 32-hex form, "
                                  "a 'urn:uuid:' prefix or surrounding braces are all tolerated. A "
                                  "non-UUID value reports is_uuid=false with a neutral note."),
            ),
            returns="json",
            tags=("uuid", "identifier", "predictability", "inspector"),
            example=_EX_UUID,
        ),
    ]
