"""Toolkit operations for three round-16 modules, across two groups.

One module, four thin wrappers that put more offline helpers behind the single
toolkit registry so the local API, the CLI, the web UI and the agent tools all
reach them the same way:

* ``importers.eml_import`` (group ``importers``) parses a raw RFC 822 / ``.eml``
  email message the researcher already captured for a phishing or email-header
  review (:func:`raven.importers.eml.import_eml`) and returns it in the shared
  import shape, exactly as the other :mod:`~raven.toolkit.ops_importers`
  operations do. The importer returns a plain
  :class:`~raven.importers.base.ImportResult`, serialized through the same
  :mod:`~raven.toolkit.ops_importers` paging and payload helpers that
  ``importers.postman_import`` and ``importers.har_import`` use (and exactly as
  ``importers.fetch_import`` does in :mod:`~raven.toolkit.ops_more_formats9`).
  No reference in the message is followed and nothing is fetched or run; the
  envelope-header notes and the links that become ``GET`` templates are review
  priorities for a human, never verdicts. Like the other importer operations it
  carries no ``sent`` key.
* ``importers.openid_config_import`` (group ``importers``) parses an OpenID
  Connect / OAuth2 discovery document the researcher captured from a
  ``/.well-known/openid-configuration`` or
  ``/.well-known/oauth-authorization-server`` endpoint
  (:func:`raven.importers.openid_config.import_openid_config`) into an endpoint
  inventory with ready-to-edit ``GET`` request templates, serialized through the
  same shared importer helpers. Every advertised flow, algorithm or endpoint is
  a place a human looks first, never a statement about the running
  authorization server, which is always to be confirmed by hand. Like the other
  importer operations it carries no ``sent`` key.
* ``reportkit.vrt_map`` (group ``reportkit``) maps a weakness name or RAVEN
  analyzer kind, offline and from a static built-in table, to the applicable
  Bugcrowd Vulnerability Rating Taxonomy (VRT) category path, its neutral
  default technical-priority rating and the canonical ``bugcrowd.com`` VRT
  reference URL for a report's classification section
  (:func:`raven.reportkit.vrt_map.vrt_map`). The priority is a neutral technical
  classification of the weakness class, never a monetary value; an unmatched
  label is left unmatched and a VRT entry is never invented. Like the other
  ``reportkit`` operations it carries no ``sent`` key.
* ``reportkit.sarif_export`` (group ``reportkit``) serialises a batch of
  findings the researcher already captured -- each a :meth:`Signal.to_dict`
  mapping or a close structured finding dict -- into a minimal, valid SARIF
  2.1.0 log for a SARIF-aware viewer, dashboard or tracker
  (:func:`raven.reportkit.sarif_export.sarif_export`). It is a formatter: it
  adds no finding, makes no verdict and changes no severity, and the userinfo of
  a URL location is stripped before it is echoed. Like the other ``reportkit``
  operations it carries no ``sent`` key.

Contract of every operation in this module:

* It is OFFLINE and pure: Python standard library plus the ``raven`` package
  only. Nothing is sent, resolved, fetched, run, compiled or broadcast. No file
  is opened; a raw email message, a discovery document, a weakness label and a
  list of findings are all data, never paths. No reference in a message or
  discovery document is followed and no clock is read.
* **Signals are review priorities for a human, never verdicts.** An imported
  email link or discovery endpoint is an unverified review candidate to confirm
  by hand, never a finding; a VRT citation tells a reader which taxonomy entry
  the class is usually filed under and that entry's default technical rating,
  never that a finding is confirmed or what any submission is worth; the SARIF
  export only reshapes the findings the researcher supplied and makes no
  judgement of its own. No attack string is ever invented; every value handled
  is the researcher's own captured input, echoed clipped and redacted. The
  wording stays neutral; a fact the input does not establish is left to be
  confirmed by hand.
* ``ctx.scope`` is passed to the two importers so instances outside it are
  reported as skipped exactly as the importers already do; it is read only and
  is never built or widened by any operation here. The two ``reportkit``
  operations read no scope.
* ``text``- and ``string``-typed parameters are re-capped locally through their
  ``max_chars`` cap, set to each wrapped module's own input limit, so oversize
  input is refused with ``too_large`` by the registry rather than silently
  coerced. ``reportkit.vrt_map`` and ``reportkit.sarif_export`` refuse a result
  that would not fit the result budget as a whole (``_RESULT_BUDGET``) rather
  than returning it cut; the two importer payloads are instead paged and
  bounded, as the other importer operations are.
* Redaction is the job of each wrapped module (the email importer strips URL
  userinfo from every captured link and the shared import payload masks
  sensitive headers, URL userinfo and JWT-shaped values; the discovery importer
  strips userinfo and masks secret-looking path and query values; ``vrt_map``
  echoes only a bounded, oversized-token-masked label and emits only the
  canonical public ``bugcrowd.com`` VRT URL; ``sarif_export`` strips the
  userinfo of a URL location and clips every field); this module does not weaken
  it and adds no raw value of its own. No ``sent`` key is set: the two import,
  the map and the export operations all follow their group's no-``sent``
  convention.
* A missing required parameter is refused with a clear ``ToolkitError`` (through
  the registry's own ``missing_parameter`` check); an empty required string is
  refused with a clear ``ToolkitError``. The four wrapped modules are fully
  defensive and never raise on malformed input, so no error funnel is needed.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List

from raven.importers import eml as _eml
from raven.importers import openid_config as _openid_config
from raven.reportkit import sarif_export as _sarif_export
from raven.reportkit import vrt_map as _vrt_map

from . import OpContext, Operation, Param, ToolkitError, to_jsonable
from .ops_importers import (
    _DEFAULT_BODY_CHARS,
    _LIMIT,
    _OFFSET,
    _call,
    _import_payload,
    _paging,
    _text_param,
)

__all__ = ["operations"]

_IMPORTERS = "importers"
_REPORTKIT = "reportkit"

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


# --------------------------------------------------------------------------- importers.eml_import

def _run_eml_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a raw email message into redacted link templates and header notes (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_eml returns a plain ImportResult the shared payload helper renders,
    # exactly as the importers.fetch_import / postman_import / har_import
    # operations serialize theirs. No reference in the message is followed; it is
    # fully defensive and does not raise on malformed input. No "sent" key.
    result = _call(_eml.import_eml, params["text"], scope=ctx.scope)
    return _import_payload(result, args, ctx)


# --------------------------------------------------------------------------- importers.openid_config_import

def _run_openid_config_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse an OIDC / OAuth2 discovery document into redacted endpoint templates (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_openid_config returns a plain ImportResult the shared payload helper
    # renders, exactly as the other importer operations serialize theirs. The
    # issuer and jwks_uri are treated as text and not followed; it is fully
    # defensive and does not raise on malformed input. No "sent" key.
    result = _call(_openid_config.import_openid_config, params["text"], scope=ctx.scope)
    return _import_payload(result, args, ctx)


# --------------------------------------------------------------------------- reportkit.vrt_map

def _run_vrt_map(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Look up the Bugcrowd VRT category/priority for a weakness class (a citation aid, not a verdict)."""
    weakness = _require(params["weakness"], "weakness")
    mapping = _vrt_map.vrt_map(weakness)                 # never raises; echoes a redacted label
    return _fit(mapping.to_dict(), "the VRT mapping")    # reportkit convention: no "sent" key


# --------------------------------------------------------------------------- reportkit.sarif_export

def _run_sarif_export(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Serialise a batch of captured findings into a SARIF 2.1.0 log (a formatter). Never raises."""
    findings = params["findings"]                        # any shape; the module is fully defensive
    tool_name = params["tool_name"]                      # defaulted by the registry
    export = _sarif_export.sarif_export(findings, tool_name=tool_name)
    return _fit(export.to_dict(), "the SARIF export")    # reportkit convention: no "sent" key


# --------------------------------------------------------------------------- examples

# A tiny raw email the researcher captured for a header / phishing review: one
# plain-text body with a single benign http link, which yields exactly one GET
# template. Nothing crafted; the URL is the researcher's own captured value.
_EX_EML = {"text": (
    "From: Example Service <no-reply@service.example.com>\r\n"
    "To: Recipient <recipient@example.test>\r\n"
    "Subject: Account notice\r\n"
    "\r\n"
    "Please review your account at https://app.example.com/account for details.\r\n"
)}

# A minimal OIDC discovery document the researcher captured: an issuer and a few
# endpoint URLs, which yield GET request templates for manual review.
_EX_OPENID = {"text": json.dumps({
    "issuer": "https://auth.example.com",
    "authorization_endpoint": "https://auth.example.com/authorize",
    "token_endpoint": "https://auth.example.com/token",
    "jwks_uri": "https://auth.example.com/jwks.json",
    "response_types_supported": ["code"],
    "grant_types_supported": ["authorization_code"],
    "code_challenge_methods_supported": ["S256"],
})}

# A free-text weakness name to look up in the static Bugcrowd VRT table.
_EX_VRT = {"weakness": "sql injection"}

# One captured finding (a Signal.to_dict-shaped dict) to serialise to SARIF. The
# fields are the researcher's own neutral observation; nothing crafted.
_EX_SARIF = {"findings": [{
    "kind": "headers.csp",
    "title": "Content-Security-Policy header not observed",
    "severity": "low",
    "evidence": "the captured response set no Content-Security-Policy header",
    "location": "https://app.example.com/account",
}]}


# --------------------------------------------------------------------------- catalogue

def operations() -> List[Operation]:
    """The four operations of this module, in a stable order."""
    return [
        Operation(
            id=f"{_IMPORTERS}.eml_import",
            title="Import an email message",
            summary=("Parses a raw RFC 822 / .eml email message the researcher captured for a "
                     "phishing or email-header review offline into redacted GET request templates "
                     "for the http(s) links it contains (tagged link, image or tracking-pixel), "
                     "with neutral envelope-header review notes (From, Reply-To and whether their "
                     "domains differ, To, Subject, Received hop count and any spf/dkim/dmarc "
                     "results) in warnings; no reference is followed and nothing is sent. Each link "
                     "and note is an unverified review candidate to confirm by hand, never a "
                     "finding."),
            run=_run_eml_import,
            params=(
                _text_param("A raw RFC 822 / .eml email message (headers and body as text). It is "
                            "parsed offline; no link in it is ever followed."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("eml", "email", "import", "requests"),
            example=_EX_EML,
        ),
        Operation(
            id=f"{_IMPORTERS}.openid_config_import",
            title="Import OIDC discovery document",
            summary=("Parses an OpenID Connect / OAuth2 discovery document the researcher captured "
                     "from a /.well-known/openid-configuration or /.well-known/"
                     "oauth-authorization-server endpoint offline into an endpoint inventory with "
                     "redacted GET request templates (authorization, token, userinfo, jwks_uri, "
                     "registration, revocation, introspection, end-session and device endpoints), "
                     "plus a neutral review summary of the advertised flows, PKCE methods, token "
                     "endpoint auth methods and id_token signing algs; out-of-scope URLs are listed "
                     "as skipped and nothing is fetched. Each endpoint and note is an unverified "
                     "review candidate to confirm against the running authorization server, never a "
                     "finding."),
            run=_run_openid_config_import,
            params=(
                _text_param("An OpenID Connect / OAuth2 discovery document as JSON text (the "
                            "metadata object). Endpoint URLs are labels for request templates and "
                            "are never opened."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("openid", "oauth2", "discovery", "import"),
            example=_EX_OPENID,
        ),
        Operation(
            id=f"{_REPORTKIT}.vrt_map",
            title="Map a weakness to Bugcrowd VRT",
            summary=("Maps a weakness name or RAVEN analyzer kind offline, from a static built-in "
                     "table, to the applicable Bugcrowd Vulnerability Rating Taxonomy (VRT) "
                     "category path, a neutral entry title, the entry's default technical-priority "
                     "rating (P1-P5 / Varies / Informational) and the canonical bugcrowd.com VRT "
                     "reference URL for a report's classification section. The priority is a "
                     "neutral technical classification of the weakness class, never a monetary "
                     "value; a citation tells a reader which taxonomy entry the class is usually "
                     "filed under, never that a finding is confirmed, and an unmatched label is "
                     "left for a manual classification. Nothing is sent, fetched or run."),
            run=_run_vrt_map,
            params=(
                Param("weakness", "string", required=True, max_chars=_vrt_map.MAX_INPUT_CHARS,
                      description="A weakness name (for example 'sql injection' or 'open redirect') "
                                  "or a RAVEN analyzer kind (for example 'ssrf.surface' or 'xss'); "
                                  "synonyms, dots/underscores and an analyzer-kind prefix are "
                                  "normalised."),
            ),
            returns="json",
            tags=("vrt", "bugcrowd", "classification", "report"),
            example=_EX_VRT,
        ),
        Operation(
            id=f"{_REPORTKIT}.sarif_export",
            title="Export findings to SARIF",
            summary=("Serialises a batch of findings the researcher already captured -- each a "
                     "Signal.to_dict mapping or a close structured finding dict -- offline into a "
                     "minimal, valid SARIF 2.1.0 log for a SARIF-aware viewer, code-scanning "
                     "dashboard or tracker, with one rule per distinct finding kind and one result "
                     "per finding (ruleId from the kind, a level mapped from the severity, a "
                     "message from the title/evidence and a location when present). It is a "
                     "formatter: it adds no finding, makes no verdict and changes no severity, the "
                     "userinfo of a URL location is stripped and every field is clipped, and "
                     "nothing is sent."),
            run=_run_sarif_export,
            params=(
                Param("findings", "json", required=True,
                      description="A JSON array of findings to serialise; each is a Signal.to_dict "
                                  "mapping or a close structured finding dict (kind, title, "
                                  "severity, evidence, location). A single finding or an empty "
                                  "array is tolerated."),
                Param("tool_name", "string", default=_sarif_export.DEFAULT_TOOL_NAME,
                      max_chars=_sarif_export.MAX_NAME_CHARS,
                      description="Name of the SARIF tool driver "
                                  f"(default '{_sarif_export.DEFAULT_TOOL_NAME}')."),
            ),
            returns="json",
            tags=("sarif", "export", "findings", "report"),
            example=_EX_SARIF,
        ),
    ]
