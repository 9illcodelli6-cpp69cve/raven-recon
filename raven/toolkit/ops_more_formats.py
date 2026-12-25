"""Toolkit operations for three later round-6 modules, across three groups.

One module, three thin wrappers that put more offline helpers behind the single
toolkit registry so the local API, the CLI, the web UI and the agent tools all
reach them the same way:

* ``importers.mitmproxy_import`` (group ``importers``) parses the researcher's
  own saved mitmproxy / mitmdump flow export into redacted request drafts
  (:func:`raven.importers.mitmproxy_flows.import_mitmproxy_flows`). It is
  serialized exactly like the other importer operations in ``ops_importers``
  (same paging, redaction and bounding), so the output matches theirs.
* ``reportkit.retest_plan`` (group ``reportkit``) turns one finding the
  researcher already verified into a structured remediation-retest plan
  (:func:`raven.reportkit.retest_plan.retest_plan`).
* ``reqlab.multipart_build`` (group ``reqlab``) assembles a
  ``multipart/form-data`` body from the parts the researcher supplies
  (:func:`raven.reqlab.multipart_builder.build`).

Contract of every operation in this module:

* It is OFFLINE and pure: Python standard library plus the ``raven`` package
  only. Nothing is sent, stored, fetched, run, compiled or broadcast. No file is
  opened; a flow export, a finding and a filename are all data, never paths.
* **Signals are review priorities for a human, never verdicts.** None of these
  operations emits a signal or a verdict: the importer returns review
  candidates, the retest plan is advice with a sign-off the researcher completes
  by hand, and the multipart bench only formats the researcher's own values. The
  wording stays neutral; a fact the input does not establish is left to be
  confirmed by hand.
* ``ctx.scope`` is read only, and only by the importer, which uses it to drop
  out-of-scope flows exactly as the importer already does. It is never built or
  widened. The clock is never read.
* ``json``- and ``text``-typed parameters are re-capped here by a serialized
  size budget (the registry does not cap a ``json`` parameter), and a result
  that would not fit the result budget is refused as a whole rather than
  returned cut -- except the importer operation, which follows its group's
  convention and bounds its output in place (``output_cuts``), the same way
  ``ops_importers`` does.
* Redaction is the job of each wrapped module (and, for the importer, of the
  shared ``ops_importers`` display pass); this module does not weaken it and
  adds no raw value of its own. A ``sent`` key is set only where its group's
  existing operations set one: the multipart build operation sets
  ``sent = False`` (like ``reqlab.variables_render_request``), while the
  importer and reportkit operations do not use a ``sent`` key. A build operation
  never sends anything.
* A missing required parameter is refused with a clear ``ToolkitError``.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Mapping

from raven.importers import mitmproxy_flows
from raven.reportkit import retest_plan as _retest
from raven.reqlab import multipart_builder

from . import OpContext, Operation, Param, ToolkitError, to_jsonable
from . import ops_importers as _imp

__all__ = ["operations"]

_IMPORTERS = "importers"
_REPORTKIT = "reportkit"
_REQLAB = "reqlab"

_INPUT_BUDGET = 2_000_000           # serialized characters of one json parameter accepted
_RESULT_BUDGET = 1_500_000          # serialized characters of a refused-whole result
_MAX_ITEMS = 5_000                  # parts accepted in one multipart build call

_RETEST_NOTE = ("Advice and a checklist for the researcher to run by hand; nothing was submitted, "
                "sent or stored, and the sign-off is theirs to complete after retesting. The "
                "retest steps reuse only the reproduction supplied; no step, input or payload was "
                "invented.")
_MULTIPART_NOTE = ("A multipart/form-data body assembled offline from the parts you supplied and "
                   "returned as data; nothing was sent. The values are your own captured input and "
                   "are not redacted here, so read the body before sharing it.")

# Keys accepted on one part object; an unknown key is refused so a typo is reported.
_PART_KEYS = ("name", "value", "filename", "content_type")


# --------------------------------------------------------------------------- shared helpers

def _cap_serialized(value: Any, name: str) -> None:
    """Re-cap a json parameter by serialized size; the registry ignores max_chars on json."""
    size = len(json.dumps(value, ensure_ascii=False, default=str))
    if size > _INPUT_BUDGET:
        raise ToolkitError(
            f"parameter {name!r} is too large to process ({size} characters, limit "
            f"{_INPUT_BUDGET}); trim the input and try again", "too_large")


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
            "split the input and try again", "too_large")
    return plain


# --------------------------------------------------------------------------- importers.mitmproxy_import

def _run_mitmproxy_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a mitmproxy / mitmdump flow export, serialized like the other importer ops."""
    args = _imp._request_args(params)         # (offset, limit, max_body_chars), validated here
    result = mitmproxy_flows.import_mitmproxy_flows(
        params["text"], scope=ctx.scope,
        include_responses=bool(params.get("include_responses")),
        skip_static=bool(params.get("skip_static")))
    # meta['requests'] holds one record per imported request, in order (like the HAR importer).
    return _imp._import_payload(result, args, ctx, per_request_meta="requests")


# --------------------------------------------------------------------------- reportkit.retest_plan

def _run_retest_plan(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Build a remediation-retest plan from one verified finding."""
    finding = _retest.RetestFinding(
        title=params.get("title") or "",
        weakness=params.get("weakness") or "",
        affected=list(params.get("affected") or ()),
        original_steps=list(params.get("original_steps") or ()),
        test_accounts=list(params.get("test_accounts") or ()),
        target_kind=params.get("target_kind") or "",
        fix_summary=params.get("fix_summary") or "",
    )
    plan = _retest.retest_plan(finding)
    out = plan.to_dict()
    out["note"] = _RETEST_NOTE
    return _fit(out, "the retest plan")


# --------------------------------------------------------------------------- reqlab.multipart_build

def _parts(value: Any) -> List[Dict[str, Any]]:
    """A JSON array of part objects (known keys only, bounded) ready for ``build``."""
    _cap_serialized(value, "parts")
    if not isinstance(value, list):
        raise ToolkitError("parameter 'parts' must be a JSON array of part objects")
    if not value:
        raise ToolkitError("parameter 'parts' must not be empty", "missing_parameter")
    if len(value) > _MAX_ITEMS:
        raise ToolkitError(f"parameter 'parts' holds at most {_MAX_ITEMS} entries", "too_large")
    out: List[Dict[str, Any]] = []
    for index, item in enumerate(value):
        if not isinstance(item, Mapping):
            raise ToolkitError(f"parts[{index}] must be an object with 'name' and 'value'")
        unknown = sorted(str(key) for key in item if key not in _PART_KEYS)
        if unknown:
            raise ToolkitError(f"parts[{index}] has unknown key(s): " + ", ".join(unknown[:5]))
        part: Dict[str, Any] = {}
        name = item.get("name")
        if name is not None and not isinstance(name, str):
            raise ToolkitError(f"parts[{index}]: 'name' must be text")
        part["name"] = name or ""
        raw_value = item.get("value")
        if raw_value is not None and not isinstance(raw_value, str):
            raise ToolkitError(f"parts[{index}]: 'value' must be text")
        part["value"] = raw_value or ""
        filename = item.get("filename")
        if filename is not None and not isinstance(filename, str):
            raise ToolkitError(f"parts[{index}]: 'filename' must be text")
        if filename is not None:
            part["filename"] = filename
        content_type = item.get("content_type")
        if content_type is not None and not isinstance(content_type, str):
            raise ToolkitError(f"parts[{index}]: 'content_type' must be text")
        if content_type:
            part["content_type"] = content_type
        out.append(part)
    return out


def _run_multipart_build(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Assemble a multipart/form-data body from supplied parts; nothing is ever sent."""
    parts = _parts(params["parts"])
    boundary = params.get("boundary") or None
    built = multipart_builder.build(parts, boundary=boundary)
    out = built.to_dict()
    out["sent"] = False                       # an assembled body, returned as data, never sent
    out["note"] = _MULTIPART_NOTE
    return _fit(out, "the multipart body")


# --------------------------------------------------------------------------- examples

_EX_MITMPROXY = json.dumps([
    {"request": {"method": "GET", "scheme": "https", "host": "app.example.com", "port": 443,
                 "path": "/api/orders?page=1", "http_version": "HTTP/1.1",
                 "headers": [["accept", "application/json"]], "content": None},
     "response": {"status_code": 200, "headers": [["content-type", "application/json"]],
                  "content": "{\"orders\":[]}"}},
    {"request": {"method": "POST", "scheme": "https", "host": "app.example.com", "port": 443,
                 "path": "/api/orders", "http_version": "HTTP/1.1",
                 "headers": [["content-type", "application/json"]],
                 "content": "{\"sku\":\"A-100\",\"quantity\":2}"},
     "response": {"status_code": 201, "headers": [["content-type", "application/json"]],
                  "content": "{\"id\":4711}"}},
])

_EX_RETEST: Dict[str, Any] = {
    "title": "IDOR in invoice download lets one customer read another customer's invoices",
    "weakness": "Insecure Direct Object Reference (IDOR)",
    "affected": ["GET /api/v1/invoices/{id}"],
    "original_steps": [
        "Sign in as account A and note the id of one invoice it owns.",
        "Sign in as account B and request GET /api/v1/invoices/<id of A>.",
        "Record the response returned to account B.",
    ],
    "test_accounts": ["Customer account A", "Customer account B"],
    "target_kind": "api",
    "fix_summary": "An ownership check was added to the invoice endpoint.",
}

_EX_MULTIPART: Dict[str, Any] = {
    "parts": [
        {"name": "title", "value": "Quarterly report"},
        {"name": "file", "value": "col1,col2\n1,2\n", "filename": "data.csv",
         "content_type": "text/csv"},
    ],
    "boundary": "----RavenMultipartBoundaryExample0001",
}


# --------------------------------------------------------------------------- catalogue

def operations() -> List[Operation]:
    """The three operations of this module, in a stable order."""
    return [
        Operation(
            id=f"{_IMPORTERS}.mitmproxy_import",
            title="Import mitmproxy flows",
            summary=("Parses the researcher's own mitmproxy / mitmdump flow export (a JSON array of "
                     "flows or one JSON object per line) offline into redacted request drafts, "
                     "listing static, duplicate and out-of-scope flows as skipped; credential-"
                     "bearing headers are masked and nothing is replayed."),
            run=_run_mitmproxy_import,
            params=(
                _imp._text_param("mitmproxy / mitmdump flow export: a JSON array of flow objects "
                                 "or one JSON object per line (JSONL)."),
                Param("include_responses", "boolean", default=True,
                      description="Keep response headers and bodies (the status code is kept "
                                  "either way)."),
                Param("skip_static", "boolean", default=True,
                      description="Skip GET / HEAD flows for images, fonts, stylesheets and media."),
                _imp._LIMIT, _imp._OFFSET, _imp._BODY_CHARS,
            ),
            returns="json",
            tags=("mitmproxy", "mitmdump", "import", "requests"),
            example={"text": _EX_MITMPROXY},
        ),
        Operation(
            id=f"{_REPORTKIT}.retest_plan",
            title="Build a remediation-retest plan",
            summary=("Turns one finding the researcher already verified into a structured offline "
                     "retest plan: preconditions, retest steps that reuse only the recorded "
                     "reproduction, expected results phrased as outcomes to confirm, regression "
                     "checks and a sign-off checklist. It is advice, not a verdict, and nothing is "
                     "submitted."),
            run=_run_retest_plan,
            params=(
                Param("title", "string", required=True, max_chars=_retest.MAX_TITLE_CHARS,
                      description="The report title of the verified finding."),
                Param("weakness", "string", max_chars=_retest.MAX_WEAKNESS_CHARS,
                      description="Weakness class or taxonomy label (free text, e.g. a CWE name); "
                                  "it only tunes the neutral expected-result wording."),
                Param("affected", "list",
                      description="Endpoints or functions the finding touches (array, or one per "
                                  "line)."),
                Param("original_steps", "list",
                      description="The reproduction steps the researcher already wrote (array, or "
                                  "one per line); they are reused, nothing is invented."),
                Param("test_accounts", "list",
                      description="Accounts or starting state the original reproduction needed."),
                Param("target_kind", "enum", choices=_retest.TARGET_KINDS,
                      description="Kind of target; anything else is treated as generic."),
                Param("fix_summary", "text", max_chars=_retest.MAX_FIX_SUMMARY_CHARS,
                      description="What the vendor says they changed (echoed, redacted, for "
                                  "context only)."),
            ),
            returns="json",
            tags=("report", "retest", "remediation", "plan"),
            example=_EX_RETEST,
        ),
        Operation(
            id=f"{_REQLAB}.multipart_build",
            title="Build a multipart/form-data body",
            summary=("Assembles a well-formed multipart/form-data body (CRLF line endings) and its "
                     "matching Content-Type boundary from the parts you supply, offline; a 'file' "
                     "part's content is simply the text you pass in, no file is opened and nothing "
                     "is sent."),
            run=_run_multipart_build,
            params=(
                Param("parts", "json", required=True,
                      description="A JSON array of part objects: each has 'name' and 'value', and "
                                  "optionally 'filename' and 'content_type'."),
                Param("boundary", "string", max_chars=256,
                      description="Optional fixed boundary for a deterministic body; omit for a "
                                  "random one. An invalid boundary falls back to a generated one."),
            ),
            returns="json",
            tags=("multipart", "form-data", "build", "repeater"),
            example=_EX_MULTIPART,
        ),
    ]
