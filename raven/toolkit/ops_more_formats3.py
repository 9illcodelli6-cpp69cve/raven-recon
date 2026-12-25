"""Toolkit operations for three more round-8 modules, across three groups.

One module, four thin wrappers that put more offline helpers behind the single
toolkit registry so the local API, the CLI, the web UI and the agent tools all
reach them the same way:

* ``importers.graphql_introspection_import`` (group ``importers``) parses the
  researcher's own captured GraphQL ``__schema`` introspection response into a
  schema inventory and, when an in-scope ``endpoint_url`` is given, redacted POST
  request drafts per root field
  (:func:`raven.importers.graphql_introspection.import_graphql_introspection`).
  It is serialized exactly like the other importer operations in
  ``ops_importers`` (same paging, redaction and bounding), so the output matches
  theirs, and like ``importers.charles_import`` it carries no ``sent`` key.
* ``reportkit.finding_dedupe`` (group ``reportkit``) clusters the researcher's
  own batch of candidate findings into likely duplicates to confirm by hand
  (:func:`raven.reportkit.finding_dedupe.dedupe_findings`). Like the other
  ``reportkit`` operations it carries no ``sent`` key.
* Two ``reqlab`` JWT-bench operations wrap :mod:`raven.reqlab.jwt_decode`:
  ``reqlab.jwt_decode`` takes one compact JWS/JWT the researcher already captured
  apart into its header, payload, claims and signature facts, and
  ``reqlab.jwt_claims`` pulls out the standard registered claims. Both are
  decode-only.

Contract of every operation in this module:

* It is OFFLINE and pure: Python standard library plus the ``raven`` package
  only. Nothing is sent, stored, fetched, run, compiled or broadcast. No file is
  opened; an introspection response, a finding batch and a token are all data,
  never paths.
* **Signals are review priorities for a human, never verdicts.** None of these
  operations emits a signal or a verdict: the importer returns an inventory and
  review-candidate request drafts, the dedupe review marks each cluster as a
  likely duplicate to confirm by hand (never a statement that two findings are
  the same issue, and never that any finding is real), and the JWT bench only
  decodes the researcher's own captured token (the declared ``alg`` and the like
  are neutral decoding facts, never advice to craft anything). The wording stays
  neutral; a fact the input does not establish is left to be confirmed by hand.
* The JWT bench is **decode only**: it never verifies a signature, re-signs,
  forges, alters-and-reencodes or mints a token, and the raw signature bytes are
  never emitted (only whether one is present).
* ``ctx.scope`` is read only, and only by the importer, which uses it to drop an
  out-of-scope endpoint exactly as the importer already does. It is never built
  or widened. The clock is never read.
* ``json``- and ``text``-typed parameters are re-capped here by a serialized
  size budget (the registry does not cap a ``json`` parameter), and a result
  that would not fit the result budget is refused as a whole rather than
  returned cut -- except the importer operation, which follows its group's
  convention and bounds its output in place (``output_cuts``), the same way
  ``ops_importers`` does.
* Redaction is the job of each wrapped module (and, for the importer, of the
  shared ``ops_importers`` display pass); this module does not weaken it and
  adds no raw value of its own. A ``sent`` key is set only where its group's
  existing operations set one: the two JWT operations set ``sent = False`` to
  make the never-send, never-sign guarantee explicit, while the importer and the
  reportkit operation do not use a ``sent`` key.
* A missing required parameter is refused with a clear ``ToolkitError``.
"""
from __future__ import annotations

import base64
import json
from typing import Any, Dict, List

from raven.importers import graphql_introspection
from raven.reportkit import finding_dedupe
from raven.reqlab import jwt_decode

from . import OpContext, Operation, Param, ToolkitError, to_jsonable
from . import ops_importers as _imp

__all__ = ["operations"]

_IMPORTERS = "importers"
_REPORTKIT = "reportkit"
_REQLAB = "reqlab"

_INPUT_BUDGET = 2_000_000           # serialized characters of one json parameter accepted
_RESULT_BUDGET = 1_500_000          # serialized characters of a refused-whole result
_MAX_ITEMS = 5_000                  # findings accepted in one call

_DEDUPE_NOTE = ("Clustered offline from the candidate findings you supplied; nothing was submitted, "
                "sent or stored. Each cluster is a likely duplicate to confirm by hand, never a "
                "statement that two findings are the same issue or that any finding is real.")
_JWT_NOTE = ("Decoded offline from the token you supplied; nothing was verified, re-signed, forged, "
             "altered or sent. The signature is reported by presence and length only, long or "
             "secret-shaped values are masked for display, and the declared algorithm is a neutral "
             "decoding fact, never advice to craft anything.")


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


# --------------------------------------------------------------------------- importers.graphql_introspection_import

def _run_graphql_introspection_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a GraphQL introspection response, serialized like the other importer ops."""
    args = _imp._request_args(params)         # (offset, limit, max_body_chars), validated here
    # The importer takes the introspection JSON positionally, then keyword
    # endpoint_url / scope.  It is defensive and never raises on bad input.
    result = graphql_introspection.import_graphql_introspection(
        params["text"], endpoint_url=_imp._optional_text(params, "endpoint_url"), scope=ctx.scope)
    # The schema inventory lives in meta; there is no per-request "requests" meta
    # list here, so per_request_meta is a harmless no-op that keeps the wiring
    # identical to the other importer operations.
    return _imp._import_payload(result, args, ctx, per_request_meta="requests")


# --------------------------------------------------------------------------- reportkit.finding_dedupe

def _findings(value: Any) -> List[Any]:
    """A bounded JSON array of candidate findings ready for ``dedupe_findings``."""
    _cap_serialized(value, "findings")
    if not isinstance(value, list):
        raise ToolkitError("parameter 'findings' must be a JSON array of finding objects")
    if len(value) > _MAX_ITEMS:
        raise ToolkitError(f"parameter 'findings' holds at most {_MAX_ITEMS} entries", "too_large")
    return value


def _run_finding_dedupe(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Cluster a batch of candidate findings into likely duplicates to confirm by hand."""
    result = finding_dedupe.dedupe_findings(_findings(params["findings"]))
    out = result.to_dict()                    # redacts and clips echoed text itself
    out["note"] = _DEDUPE_NOTE
    return _fit(out, "the dedupe review")


# --------------------------------------------------------------------------- reqlab JWT bench

def _run_jwt_decode(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Decode one compact JWS/JWT into its parts; never verified, signed or sent."""
    result = jwt_decode.decode(params["token"])
    out = result.to_dict()                    # redact=True by default: secret-shaped values masked
    out["sent"] = False                       # decode-only: nothing is ever signed, forged or sent
    out["note"] = _JWT_NOTE
    return _fit(out, "the decoded token")


def _run_jwt_claims(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Summarise the standard registered claims of a token; no clock read, no expiry verdict."""
    result = jwt_decode.claims_summary(params["token"])
    out = result.to_dict()                    # redact=True by default: secret-shaped values masked
    out["sent"] = False                       # decode-only: nothing is ever signed, forged or sent
    out["note"] = _JWT_NOTE
    return _fit(out, "the token claims")


# --------------------------------------------------------------------------- examples

def _ref(kind: str, name: str = "") -> Dict[str, Any]:
    return {"kind": kind, "name": name} if name else {"kind": kind}


def _non_null(inner: Dict[str, Any]) -> Dict[str, Any]:
    return {"kind": "NON_NULL", "ofType": inner}


# An ordinary introspection response: a Query and a Mutation over a small schema.
_EX_INTROSPECTION = json.dumps({"data": {"__schema": {
    "queryType": {"name": "Query"},
    "mutationType": {"name": "Mutation"},
    "subscriptionType": None,
    "directives": [{"name": "auth"}],
    "types": [
        {"kind": "OBJECT", "name": "Query", "fields": [
            {"name": "me", "type": _ref("OBJECT", "User"), "args": []},
            {"name": "order", "type": _ref("OBJECT", "Order"),
             "args": [{"name": "id", "type": _non_null(_ref("SCALAR", "ID"))}]},
        ]},
        {"kind": "OBJECT", "name": "Mutation", "fields": [
            {"name": "cancelOrder", "type": _ref("SCALAR", "Boolean"),
             "args": [{"name": "id", "type": _non_null(_ref("SCALAR", "ID"))}]},
        ]},
        {"kind": "OBJECT", "name": "User", "fields": [
            {"name": "id", "type": _non_null(_ref("SCALAR", "ID"))},
            {"name": "name", "type": _ref("SCALAR", "String")},
            {"name": "email", "type": _ref("SCALAR", "String")},
        ]},
        {"kind": "OBJECT", "name": "Order", "fields": [
            {"name": "id", "type": _non_null(_ref("SCALAR", "ID"))},
            {"name": "total", "type": _ref("SCALAR", "Float")},
        ]},
    ],
}}})

_EX_FINDINGS: List[Dict[str, Any]] = [
    {"title": "IDOR in invoice download", "weakness": "IDOR",
     "endpoint": "https://api.example.com/api/v1/invoices/1001", "parameter": "id"},
    {"title": "One account can download another account's invoice", "weakness": "IDOR",
     "endpoint": "https://api.example.com/api/v1/invoices/2002", "parameter": "id"},
    {"title": "Reflected XSS in the search box", "weakness": "Cross-site scripting",
     "endpoint": "https://www.example.com/search", "parameter": "q"},
]


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _example_jwt() -> str:
    """A benign compact JWT built at runtime (no real-looking secret is hardcoded)."""
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
    payload = _b64url(json.dumps({
        "iss": "example-issuer", "sub": "demo-user", "aud": "example-api",
        "iat": 1700000000, "nbf": 1700000000, "exp": 1700003600,
        "jti": "demo-0001", "role": "user",
    }).encode("utf-8"))
    signature = _b64url(b"demo-signature")    # a placeholder; its bytes are never emitted
    return f"{header}.{payload}.{signature}"


_EX_JWT = {"token": _example_jwt()}


# --------------------------------------------------------------------------- catalogue

def operations() -> List[Operation]:
    """The four operations of this module, in a stable order."""
    return [
        Operation(
            id=f"{_IMPORTERS}.graphql_introspection_import",
            title="Import GraphQL introspection",
            summary=("Parses the researcher's own captured GraphQL __schema introspection response "
                     "(the JSON a query IntrospectionQuery returns) offline into a schema inventory "
                     "and, when an in-scope endpoint_url is given, redacted POST request drafts per "
                     "root query and mutation field; subscriptions are inventoried only, credential-"
                     "bearing headers are masked and nothing is sent."),
            run=_run_graphql_introspection_import,
            params=(
                _imp._text_param("GraphQL introspection result as JSON text: a response shaped "
                                 "{\"data\": {\"__schema\": ...}} or {\"__schema\": ...}."),
                Param("endpoint_url", "string", max_chars=_imp._URL_CAP,
                      description="Absolute http(s) GraphQL endpoint URL used in the request drafts "
                                  "(a label for the Repeater, never opened); omit to get the "
                                  "inventory only."),
                _imp._LIMIT, _imp._OFFSET, _imp._BODY_CHARS,
            ),
            returns="json",
            tags=("graphql", "introspection", "import", "requests"),
            example={"text": _EX_INTROSPECTION, "endpoint_url": "https://api.example.com/graphql"},
        ),
        Operation(
            id=f"{_REPORTKIT}.finding_dedupe",
            title="Cluster near-duplicate findings",
            summary=("Groups the researcher's own batch of candidate findings that are likely the "
                     "same issue offline (shared weakness class and endpoint / parameter family) "
                     "into clusters with a suggested canonical title and member indices, leaving "
                     "the rest as singletons; echoed text is redacted and nothing is submitted. A "
                     "cluster is a lead to confirm by hand, not a verdict."),
            run=_run_finding_dedupe,
            params=(
                Param("findings", "json", required=True,
                      description="A JSON array of candidate finding objects; each may carry a "
                                  "title, weakness (taxonomy label), endpoint / url, parameter and "
                                  "a short evidence summary (common aliases such as 'url' or 'cwe' "
                                  "are accepted)."),
            ),
            returns="json",
            tags=("report", "findings", "dedupe", "clusters"),
            example={"findings": _EX_FINDINGS},
        ),
        Operation(
            id=f"{_REQLAB}.jwt_decode",
            title="Decode a JWT",
            summary=("Splits one captured compact JWS/JWT offline into its header, payload, standard "
                     "claims, declared algorithm and whether a signature is present (its raw bytes "
                     "are never emitted); long or secret-shaped values are masked for display. "
                     "Decode only: the token is never verified, re-signed, forged or sent."),
            run=_run_jwt_decode,
            params=(
                Param("token", "text", required=True, max_chars=jwt_decode.MAX_INPUT,
                      description="A captured compact JWS/JWT; an optional leading 'Bearer ' is "
                                  "stripped."),
            ),
            returns="json",
            tags=("jwt", "decode", "token", "repeater"),
            example=_EX_JWT,
        ),
        Operation(
            id=f"{_REQLAB}.jwt_claims",
            title="Summarise JWT claims",
            summary=("Pulls the standard registered claims (iss, sub, aud, exp, iat, nbf, jti) out "
                     "of one captured compact JWT offline; for the temporal claims it surfaces the "
                     "raw epoch value and an ISO rendering of that same value. The system clock is "
                     "never read and no expiry or validity decision is made; secret-shaped values "
                     "are masked and nothing is verified or sent."),
            run=_run_jwt_claims,
            params=(
                Param("token", "text", required=True, max_chars=jwt_decode.MAX_INPUT,
                      description="A captured compact JWS/JWT; an optional leading 'Bearer ' is "
                                  "stripped."),
            ),
            returns="json",
            tags=("jwt", "claims", "token", "repeater"),
            example=_EX_JWT,
        ),
    ]
