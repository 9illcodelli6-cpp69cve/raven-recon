"""Toolkit operations for two more round-9 modules, across two groups.

One module, three thin wrappers that put more offline helpers behind the single
toolkit registry so the local API, the CLI, the web UI and the agent tools all
reach them the same way:

* ``reportkit.remediation_guide`` (group ``reportkit``) maps one weakness label
  (a free-text class name, a short description or a CWE reference) to standard,
  neutral remediation guidance the researcher can adapt for the remediation
  section of a report
  (:func:`raven.reportkit.remediation_guide.remediation_guide`). Like the other
  ``reportkit`` operations it carries no ``sent`` key.
* Two ``reqlab`` hash-bench operations wrap :mod:`raven.reqlab.hash_tool`:
  ``reqlab.hash_digest`` turns one captured text into hex message digests for a
  small allow-list of one-way algorithms (:func:`raven.reqlab.hash_tool.digest`),
  and ``reqlab.hash_compare`` reports whether two captured texts have the same
  SHA-256 digest (:func:`raven.reqlab.hash_tool.compare`). Both are offline
  measurements and, like the ``reqlab`` JWT bench, set ``sent = False``.

Contract of every operation in this module:

* It is OFFLINE and pure: Python standard library plus the ``raven`` package
  only. Nothing is sent, stored, fetched, run, compiled or broadcast. No file is
  opened; a weakness label, a captured text and a pair of captured texts are all
  data, never paths.
* **Signals are review priorities for a human, never verdicts.** None of these
  operations emits a signal or a verdict: the remediation guide is advice to
  read, adapt and confirm against the real code (never a statement that a fix is
  needed or will work), and the hash bench only measures the researcher's own
  captured bytes (a matching or differing digest is a fact about two byte blobs,
  never a security or access-control verdict). The wording stays neutral; a fact
  the input does not establish is left to be confirmed by hand.
* The hash bench is **hashing only**: it computes plain, keyless, one-way
  message digests. It never signs, never computes an HMAC or any keyed digest,
  takes no key, and never produces or verifies an authentication token; MD5 and
  SHA-1 are offered only for legacy matching and are labelled as such by the
  wrapped module.
* ``ctx.scope`` is never read, built or widened by any operation here, and the
  clock is never read.
* ``text``- and ``string``-typed parameters are bounded by the registry through
  their ``max_chars`` cap (oversize input -> ``too_large``); a result that would
  not fit the result budget is refused as a whole rather than returned cut.
* Redaction is the job of each wrapped module (the guide redacts the echoed
  label; the hash bench never echoes its input at all); this module does not
  weaken it and adds no raw value of its own. A ``sent`` key is set only where
  its group's existing operations set one: the two hash operations set
  ``sent = False`` to make the never-sign, never-send guarantee explicit, while
  the reportkit operation does not use a ``sent`` key.
* A missing required parameter is refused with a clear ``ToolkitError`` (through
  the registry's own ``missing_parameter`` check).
"""
from __future__ import annotations

import json
from typing import Any, Dict, List

from raven.reportkit import remediation_guide
from raven.reqlab import hash_tool

from . import OpContext, Operation, Param, ToolkitError, to_jsonable

__all__ = ["operations"]

_REPORTKIT = "reportkit"
_REQLAB = "reqlab"

_RESULT_BUDGET = 1_500_000          # serialized characters of a refused-whole result


# --------------------------------------------------------------------------- shared helper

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


# --------------------------------------------------------------------------- reportkit.remediation_guide

def _run_remediation_guide(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Map a weakness label to standard, neutral remediation guidance (no verdict)."""
    weakness = params["weakness"]
    cwe = params.get("cwe")
    # A plain label alone goes in as a string; with a CWE reference, a small dict
    # carries both so the module's own classifier reads them (it never raises).
    arg: Any = {"weakness": weakness, "cwe": cwe} if cwe else weakness
    guide = remediation_guide.remediation_guide(arg)
    return _fit(guide.to_dict(), "the remediation guide")   # reportkit convention: no "sent" key


# --------------------------------------------------------------------------- reqlab hash bench

def _run_hash_digest(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Hex message digests of one captured text; keyless, one-way, never signed or sent."""
    out = hash_tool.digest(params["data"], algos=params.get("algos"))
    out["sent"] = False                       # hashing only: nothing is ever keyed, signed or sent
    return _fit(out, "the digests")


def _run_hash_compare(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Whether two captured texts share a SHA-256 digest; a byte-equality measurement, not a verdict."""
    out = hash_tool.compare(params["a"], params["b"])
    out["sent"] = False                       # hashing only: nothing is ever keyed, signed or sent
    return _fit(out, "the comparison")


# --------------------------------------------------------------------------- examples

# A benign weakness label (the researcher's own class name); the guide invents nothing.
_EX_REMEDIATION = {"weakness": "reflected XSS"}

# A short captured text to fingerprint, and two short texts to compare for byte-equality.
_EX_DIGEST = {"data": "the quick brown fox", "algos": ["sha256", "sha1"]}
_EX_COMPARE = {"a": "the quick brown fox", "b": "the quick brown fox"}


# --------------------------------------------------------------------------- catalogue

def operations() -> List[Operation]:
    """The three operations of this module, in a stable order."""
    return [
        Operation(
            id=f"{_REPORTKIT}.remediation_guide",
            title="Remediation guidance for a weakness",
            summary=("Maps one weakness label (a class name, a short description or a CWE "
                     "reference) offline to standard, neutral remediation guidance for the "
                     "remediation section of a report: a summary, concrete root-cause fix steps, "
                     "common wrong fixes to avoid, and OWASP/CWE references. The guidance is "
                     "framework-agnostic advice to adapt and confirm against the real code, never "
                     "a verdict that a fix is needed or will work; nothing is sent."),
            run=_run_remediation_guide,
            params=(
                Param("weakness", "text", required=True, max_chars=remediation_guide.MAX_INPUT_CHARS,
                      description="Weakness label or short description, for example 'reflected XSS', "
                                  "'IDOR' or 'SSRF' (a CWE reference such as 'CWE-79' works too). An "
                                  "unrecognised label yields the generic secure-coding guide."),
                Param("cwe", "string", max_chars=200,
                      description="Optional CWE reference to steer the class match, written as 79 or "
                                  "CWE-79 (several may be given, separated by spaces or commas)."),
            ),
            returns="json",
            tags=("report", "remediation", "fix", "cwe"),
            example=_EX_REMEDIATION,
        ),
        Operation(
            id=f"{_REQLAB}.hash_digest",
            title="Hash captured evidence",
            summary=("Computes hex message digests of one captured text offline for a safe "
                     "allow-list of one-way hash algorithms (md5, sha1, sha256, sha512, blake2b), "
                     "to fingerprint or de-duplicate the researcher's own captured evidence. The "
                     "input is never echoed back; md5 and sha1 are produced for legacy matching "
                     "only. Hashing only: no key is taken, nothing is signed, no HMAC is computed "
                     "and nothing is sent."),
            run=_run_hash_digest,
            params=(
                Param("data", "text", required=True, max_chars=hash_tool.MAX_DATA_BYTES,
                      description="The captured text to hash; a value longer than the cap is hashed "
                                  "by its leading bytes only and a note says so."),
                Param("algos", "list",
                      description="Optional subset of the allow-list (md5, sha1, sha256, sha512, "
                                  "blake2b); names are case- and separator-insensitive. Omit to "
                                  "compute every allow-listed algorithm."),
            ),
            returns="json",
            tags=("hash", "digest", "evidence", "fingerprint"),
            example=_EX_DIGEST,
        ),
        Operation(
            id=f"{_REQLAB}.hash_compare",
            title="Compare two captured values by hash",
            summary=("Reports offline whether two captured texts have the same SHA-256 digest, for "
                     "evidence integrity and de-duplication (confirming two captured responses are "
                     "byte-identical, or that a body changed). Neither input is echoed back. The "
                     "match is a byte-equality measurement for a human reviewer, never an access-"
                     "control or security verdict; nothing is keyed, signed or sent."),
            run=_run_hash_compare,
            params=(
                Param("a", "text", required=True, max_chars=hash_tool.MAX_DATA_BYTES,
                      description="The first captured text."),
                Param("b", "text", required=True, max_chars=hash_tool.MAX_DATA_BYTES,
                      description="The second captured text."),
            ),
            returns="json",
            tags=("hash", "compare", "evidence", "integrity"),
            example=_EX_COMPARE,
        ),
    ]
