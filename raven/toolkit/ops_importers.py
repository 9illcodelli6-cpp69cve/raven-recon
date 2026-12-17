"""Toolkit operations for the offline importers (group ``importers``).

Each operation parses one document the operator already has (an OpenAPI
specification, a GraphQL SDL file, a HAR capture, a Postman or other API-client
collection, a Burp XML export, the saved output of a recon tool, a published
program scope) and returns what the matching ``raven.importers`` module found.

Contract of every operation in this module:

* It only PARSES the supplied text.  Nothing is sent, nothing is stored and the
  workspace scope is never changed.  Parameters are data, never paths.
* ``ctx.scope`` is passed to importers that accept a scope, so entries outside
  it are reported as skipped exactly as the importer already does.  It is read
  only.  The scope operations return a PROPOSAL (and its difference to the
  active scope) as data for the operator to review; they never build or save a
  scope.
* Requests are returned as plain dicts in display form: the importer's own
  ``to_dict(redact=True)`` first, then the name- and shape-based redaction of
  ``raven.importers.har.export_har`` (secret-named headers, query, form,
  multipart and JSON fields, URL userinfo, JWT-shaped strings) and a mask for
  secret-named XML elements and attributes.  Bodies are scrubbed by shape, not
  by their declared content type.  Redaction is best effort: a secret under an
  innocent name, in a URL path or inside free text is not detected, and bodies
  above 1,000,000 characters are not scanned for markup.
* Output is bounded: lists are paged with ``limit`` / ``offset`` and the number
  of omitted entries is reported, bodies and long strings are cut, and every
  cut is counted in ``output_cuts``.
* Findings, issues and signals taken from a document are review candidates for
  a human, never a verdict.
"""
from __future__ import annotations

import base64
import dataclasses
import json
import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from raven.analyzers.base import clip
from raven.importers import (
    burp_xml,
    collections_misc,
    graphql_sdl,
    har,
    openapi,
    postman,
    scope_import,
    tool_output,
)
from raven.importers.base import MAX_ITEMS, SENSITIVE_HEADERS, ImportedRequest, ImportResult

from . import MAX_INPUT_CHARS, OpContext, Operation, Param, ToolkitError, to_jsonable

__all__ = ["operations"]

_GROUP = "importers"
_TEXT_CAP = MAX_INPUT_CHARS          # one document; the registry caps a whole call at this size
_URL_CAP = 2_000
_DEFAULT_LIMIT = 50
_MAX_LIMIT = 500
_MAX_OFFSET = MAX_ITEMS
_DEFAULT_SIGNALS = 200
_MAX_SIGNALS = 1_000
_DEFAULT_BODY_CHARS = 2_000
_MAX_BODY_CHARS = 100_000
_MAX_SKIPPED = 200                   # skipped records returned per call
_MAX_WARNINGS = 100
_LIST_ITEMS = 200                    # entries kept per list or mapping in meta / summaries
_STRING_CHARS = 1_000                # characters kept per string in meta / summaries
_REQUEST_ITEMS = 100                 # headers, tags and similar entries kept per request
_REQUEST_CHARS = 4_000               # characters kept per URL, header value or label
_ISSUE_CHARS = 4_000                 # characters kept per text field of a Burp issue
_SCOPE_ITEMS = 2_000                 # rules kept per list of a scope proposal
_MAX_DEPTH = 12
_MAX_MARKUP_CHARS = 1_000_000       # bodies above this size are not scanned for markup secrets
_REDACTED = "[redacted]"
_WITHHELD = "[withheld]"
# Body types whose field syntax har.export_har can scrub; each is tried on every body.
_BODY_HINTS = ("text/plain", "application/x-www-form-urlencoded", "multipart/form-data")

# Secret-looking element and attribute names in XML / HTML bodies (a name heuristic).
_SECRET_NAME = re.compile(
    r"pass(?:word|wd|phrase|code)?|pwd|secret|token|api[_-]?key|credential|session|signature|otp|auth",
    re.IGNORECASE)
_MARKUP_ELEMENT = re.compile(
    r"<((?:[A-Za-z_][\w.-]{0,40}:)?[A-Za-z_][\w.-]{0,80})((?:\s[^<>]{0,300})?)>"
    r"([^<>]{1,4096})</\1\s{0,8}>")
_MARKUP_ATTRIBUTE = re.compile(
    r"(?<![\w.:-])([A-Za-z_][\w.:-]{0,80})(\s{0,4}=\s{0,4})(\"[^\"<>]{1,2048}\"|'[^'<>]{1,2048}')")

_NOTE = ("Parsed offline from the supplied text. Nothing was sent, nothing was stored and the "
         "workspace scope was not changed.")
_CANDIDATE_NOTE = ("Imported entries are unverified review candidates. Severity is a review "
                   "priority taken from the source, not a verdict.")
_PROPOSAL_NOTE = ("This is a proposal for the operator to review. Nothing was saved and the "
                  "workspace scope was not changed.")


# --------------------------------------------------------------------------- bounding

class _Cuts:
    """Counts what was cut from one result so the caller can see that it is partial."""

    __slots__ = ("items", "strings")

    def __init__(self) -> None:
        self.items = 0
        self.strings = 0

    def to_dict(self) -> Dict[str, int]:
        return {"items": self.items, "strings": self.strings}


def _shrink(value: Any, cuts: _Cuts, *, items: int = _LIST_ITEMS, chars: int = _STRING_CHARS,
            depth: int = 0) -> Any:
    """Bounded copy of JSON-safe data: long strings, lists and mappings are cut and counted."""
    if isinstance(value, str):
        if len(value) > chars:
            cuts.strings += 1
            return value[:chars] + f"…[+{len(value) - chars} chars]"
        return value
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if depth >= _MAX_DEPTH:
        cuts.items += 1
        return "…[nested too deeply]"
    if isinstance(value, Mapping):
        out: Dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= items:
                cuts.items += len(value) - items
                break
            out[str(key)[:200]] = _shrink(item, cuts, items=items, chars=chars, depth=depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        if len(value) > items:
            cuts.items += len(value) - items
        return [_shrink(item, cuts, items=items, chars=chars, depth=depth + 1)
                for item in value[:items]]
    return str(value)[:chars]


def _bounded(value: Any, cuts: _Cuts, **limits: int) -> Any:
    return _shrink(to_jsonable(value), cuts, **limits)


def _capped(values: Any, limit: int, cuts: _Cuts, *, chars: int = _STRING_CHARS) -> Tuple[list, int]:
    """The first ``limit`` entries of a list in bounded form, and how many were left out."""
    values = list(values) if isinstance(values, (list, tuple)) else []
    kept = [_bounded(item, cuts, chars=chars) for item in values[:limit]]
    return kept, max(0, len(values) - limit)


def _page_info(offset: int, limit: int, returned: int, total: int) -> Dict[str, int]:
    return {"offset": offset, "limit": limit, "returned": returned, "total": total,
            "omitted": max(0, total - returned)}


# --------------------------------------------------------------------------- parameters

def _int_in(params: Mapping[str, Any], name: str, low: int, high: int) -> int:
    value = params.get(name)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ToolkitError(f"parameter {name!r} must be between {low} and {high}")
    return value


def _document(params: Mapping[str, Any], name: str = "text") -> str:
    text = params.get(name)
    if not isinstance(text, str) or not text.strip():
        raise ToolkitError(f"parameter {name!r} is empty")
    return text


def _optional_text(params: Mapping[str, Any], name: str) -> Optional[str]:
    value = params.get(name)
    if not isinstance(value, str) or not value.strip():
        return None
    return value.strip()


def _mapping_param(params: Mapping[str, Any], name: str, *, flat: bool) -> Optional[dict]:
    """A JSON object parameter, or ``None`` when it was not given."""
    value = params.get(name)
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ToolkitError(f"parameter {name!r} must be a JSON object")
    if flat:
        for key, item in value.items():
            if item is not None and not isinstance(item, (str, int, float, bool)):
                raise ToolkitError(f"parameter {name!r} must map names to plain values "
                                   f"(see {clip(key, 60)!r})")
    return value


def _paging(params: Mapping[str, Any]) -> Tuple[int, int]:
    return _int_in(params, "offset", 0, _MAX_OFFSET), _int_in(params, "limit", 1, _MAX_LIMIT)


def _request_args(params: Mapping[str, Any]) -> Tuple[int, int, int]:
    """Validated ``(offset, limit, max_body_chars)``, checked before any parsing starts."""
    offset, limit = _paging(params)
    return offset, limit, _int_in(params, "max_body_chars", 0, _MAX_BODY_CHARS)


def _call(func: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Run an importer; its documented rejections become short ``invalid_input`` messages."""
    try:
        return func(*args, **kwargs)
    except ToolkitError:
        raise
    except ValueError as exc:            # includes ImportError_ and its subclasses
        raise ToolkitError(clip(str(exc), 240) or "the document was rejected") from None


def _text_param(description: str) -> Param:
    return Param("text", "text", required=True, description=description, max_chars=_TEXT_CAP)


_LIMIT = Param("limit", "integer", default=_DEFAULT_LIMIT,
               description=f"Maximum entries returned per list (1 to {_MAX_LIMIT}).")
_OFFSET = Param("offset", "integer", default=0,
                description="Entries to skip before the returned page (for paging).")
_BODY_CHARS = Param("max_body_chars", "integer", default=_DEFAULT_BODY_CHARS,
                    description=f"Cut each request body after this many characters (0 to {_MAX_BODY_CHARS}).")
_BASE_URL = Param("base_url", "string", max_chars=_URL_CAP,
                  description="Absolute http(s) URL that replaces the document's server URL.")
_ALLOW_DTD = Param("allow_burp_dtd", "boolean", default=False,
                   description="Accept the element-only DTD Burp writes; any other DOCTYPE is still refused.")
_VARIABLES = Param("variables", "json",
                   description="Flat JSON object of variable values (name to value) that override the file's own.")


# --------------------------------------------------------------------------- requests

def _withheld(shadow: ImportedRequest) -> Dict[str, Any]:
    """Fallback display form when the second redaction pass could not run."""
    return {"url": _WITHHELD, "headers": {name: _WITHHELD for name in shadow.headers},
            "body": None, "redaction": "withheld"}


def _element_sub(match: "re.Match[str]") -> str:
    name, attributes, value = match.group(1), match.group(2), match.group(3)
    if not _SECRET_NAME.search(name.rpartition(":")[2]) or not value.strip() or value == _REDACTED:
        return match.group(0)
    return f"<{name}{attributes}>{_REDACTED}</{name}>"


def _attribute_sub(match: "re.Match[str]") -> str:
    if not _SECRET_NAME.search(match.group(1).rpartition(":")[2]):
        return match.group(0)
    quote = match.group(3)[0]
    return match.group(1) + match.group(2) + quote + _REDACTED + quote


def _scrub_markup(body: str) -> str:
    """Mask the text of secret-named elements and attributes in an XML / HTML body."""
    if "<" not in body or len(body) > _MAX_MARKUP_CHARS:
        return body
    return _MARKUP_ATTRIBUTE.sub(_attribute_sub, _MARKUP_ELEMENT.sub(_element_sub, body))


def _har_pass(shadows: List[ImportedRequest]) -> Optional[List[dict]]:
    """``har.export_har(redact=True)`` over ``shadows``: one request dict each, or ``None``."""
    try:
        entries = har.export_har(shadows, redact=True)["log"]["entries"]
    except (ValueError, TypeError, KeyError):
        return None
    if not isinstance(entries, list) or len(entries) != len(shadows):
        return None
    requests = [entry.get("request") if isinstance(entry, dict) else None for entry in entries]
    return requests if all(isinstance(request, dict) for request in requests) else None


def _scrub_bodies(bodies: List[Optional[str]]) -> Optional[List[Optional[str]]]:
    """Scrub each body by shape under every body type the HAR redaction knows.

    The declared content type is only a hint (and a binary one would switch the
    scrubbing off), so it is not used: JSON, form and multipart fields are masked
    wherever they appear.  ``None`` means the pass could not run.
    """
    current = list(bodies)
    for hint in _BODY_HINTS:
        requests = _har_pass([
            ImportedRequest(method="POST", url="", headers={"Content-Type": hint}, body=body)
            for body in current])
        if requests is None:
            return None
        scrubbed: List[Optional[str]] = []
        for body, request in zip(current, requests):
            post = request.get("postData")
            text = post.get("text") if isinstance(post, dict) else None
            if body is not None and not isinstance(text, str):
                return None
            scrubbed.append(text if body is not None else None)
        current = scrubbed
    return [None if body is None else _scrub_markup(body) for body in current]


def _scrub_requests(plain: List[dict]) -> List[Dict[str, Any]]:
    """Second redaction pass over already redacted request dicts.

    ``har.export_har(redact=True)`` masks by name and shape (secret-named headers,
    query, form and JSON fields, URL userinfo, JWT-shaped strings), which covers
    importers whose requests keep captured values verbatim.  Secret-named XML
    elements and attributes are masked here because that pass leaves markup alone.
    """
    shadows = []
    bodies: List[Optional[str]] = []
    for data in plain:
        headers = data.get("headers")
        body = data.get("body")
        shadows.append(ImportedRequest(
            method=str(data.get("method") or ""),
            url=str(data.get("url") or ""),
            headers={str(k): str(v) for k, v in headers.items()} if isinstance(headers, dict) else {},
        ))
        bodies.append(body if isinstance(body, str) else None)
    requests = _har_pass(shadows)
    scrubbed = _scrub_bodies(bodies)
    if requests is None or scrubbed is None:
        return [_withheld(shadow) for shadow in shadows]
    out = []
    for shadow, request, body in zip(shadows, requests, scrubbed):
        listed = request.get("headers")
        names = list(shadow.headers)
        if not isinstance(listed, list) or len(listed) != len(names):
            out.append(_withheld(shadow))
            continue
        headers = {}
        for name, item in zip(names, listed):
            value = item.get("value") if isinstance(item, dict) else _WITHHELD
            headers[name] = _REDACTED if name.lower() in SENSITIVE_HEADERS else str(value)
        out.append({"url": str(request.get("url") or ""), "headers": headers, "body": body})
    return out


def _display_requests(page: List[Any], body_chars: int, cuts: _Cuts) -> List[Dict[str, Any]]:
    plain = []
    for request in page:
        data = to_jsonable(request.to_dict(redact=True))
        plain.append(data if isinstance(data, dict) else {})
    out = []
    for data, scrubbed in zip(plain, _scrub_requests(plain)):
        data.update(scrubbed)
        body = data.get("body")
        shown: Dict[str, Any] = {}
        for key, value in data.items():
            if key != "body":
                shown[key] = _shrink(value, cuts, items=_REQUEST_ITEMS, chars=_REQUEST_CHARS)
            elif isinstance(body, str) and len(body) > body_chars:
                cuts.strings += 1
                shown["body"] = body[:body_chars]
                shown["body_truncated"] = True
                shown["body_chars"] = len(body)
            else:
                shown["body"] = body if isinstance(body, str) else None
        out.append(shown)
    return out


def _import_payload(result: ImportResult, args: Tuple[int, int, int], ctx: OpContext, *,
                    drop_meta: Tuple[str, ...] = (), per_request_meta: str = "",
                    extra: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """The bounded, redacted display form of one ``ImportResult``."""
    offset, limit, body_chars = args
    cuts = _Cuts()
    requests = list(result.requests)
    page = requests[offset:offset + limit]
    shown = _display_requests(page, body_chars, cuts)

    meta = dict(result.meta) if isinstance(result.meta, dict) else {}
    records = meta.pop(per_request_meta, None) if per_request_meta else None
    if isinstance(records, list) and len(records) == len(requests):
        for index, item in enumerate(shown):
            item["capture"] = _bounded(records[offset + index], cuts)
    for key in drop_meta:
        meta.pop(key, None)

    skipped, skipped_omitted = _capped(result.skipped, _MAX_SKIPPED, cuts)
    warnings, warnings_omitted = _capped(result.warnings, _MAX_WARNINGS, cuts)
    payload: Dict[str, Any] = {
        "source": str(result.source),
        "summary": _bounded(result.summary(), cuts),
        "page": _page_info(offset, limit, len(shown), len(requests)),
        "requests": shown,
        "skipped": skipped,
        "skipped_omitted": skipped_omitted,
        "warnings": warnings,
        "warnings_omitted": warnings_omitted,
        "meta": _bounded(meta, cuts),
    }
    if extra:
        payload.update(extra)
    payload["scope_applied"] = ctx.scope is not None
    payload["output_cuts"] = cuts.to_dict()
    payload["note"] = _NOTE
    return payload


def _overview(data: Any, ctx: OpContext, **extra: Any) -> Dict[str, Any]:
    """A bounded summary-only result (no requests)."""
    cuts = _Cuts()
    payload: Dict[str, Any] = dict(extra)
    payload["summary"] = _bounded(data, cuts)
    payload["scope_applied"] = ctx.scope is not None
    payload["output_cuts"] = cuts.to_dict()
    payload["note"] = _NOTE
    return payload


# --------------------------------------------------------------------------- openapi

def _openapi_result(params: Mapping[str, Any], ctx: OpContext) -> ImportResult:
    return _call(openapi.import_openapi, _document(params),
                 base_url=_optional_text(params, "base_url"), scope=ctx.scope)


def _run_openapi_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    args = _request_args(params)
    result = _openapi_result(params, ctx)
    return _import_payload(result, args, ctx, drop_meta=("operations",))


def _run_openapi_inventory(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    offset, limit = _paging(params)
    result = _openapi_result(params, ctx)
    cuts = _Cuts()
    meta = dict(result.meta) if isinstance(result.meta, dict) else {}
    inventory = meta.pop("operations", [])
    inventory = inventory if isinstance(inventory, list) else []
    page = [_bounded(item, cuts, items=_REQUEST_ITEMS) for item in inventory[offset:offset + limit]]
    skipped, skipped_omitted = _capped(result.skipped, _MAX_SKIPPED, cuts)
    warnings, warnings_omitted = _capped(result.warnings, _MAX_WARNINGS, cuts)
    return {
        "source": str(result.source),
        "document": _bounded(meta, cuts),
        "page": _page_info(offset, limit, len(page), len(inventory)),
        "operations": page,
        "skipped": skipped,
        "skipped_omitted": skipped_omitted,
        "warnings": warnings,
        "warnings_omitted": warnings_omitted,
        "scope_applied": ctx.scope is not None,
        "output_cuts": cuts.to_dict(),
        "note": _NOTE,
    }


def _run_openapi_signals(params: Dict[str, Any], ctx: OpContext) -> List[Any]:
    limit = _int_in(params, "limit", 1, _MAX_SIGNALS)
    result = _openapi_result(params, ctx)
    signals = _call(openapi.analyze_spec, result)
    return list(signals)[:limit]         # highest review priority first


# --------------------------------------------------------------------------- graphql_sdl

def _run_graphql_sdl_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    args = _request_args(params)
    depth = _int_in(params, "max_depth", 1, 6)
    result = _call(graphql_sdl.import_graphql_sdl, _document(params),
                   endpoint_url=_optional_text(params, "endpoint_url"), scope=ctx.scope,
                   max_depth=depth)
    return _import_payload(result, args, ctx)


def _run_graphql_sdl_summary(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    text = _document(params)
    schema = _call(graphql_sdl.load_schema, text)
    return _overview(_call(graphql_sdl.sdl_summary, schema), ctx,
                     format=graphql_sdl.detect_schema_format(text))


# --------------------------------------------------------------------------- har

def _run_har_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    args = _request_args(params)
    # Responses are not part of the display form, so they are not decoded at all.
    result = _call(har.import_har, _document(params), scope=ctx.scope, include_responses=False,
                   skip_static=bool(params.get("skip_static")))
    return _import_payload(result, args, ctx, per_request_meta="requests")


def _run_har_summary(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    result = _call(har.import_har, _document(params), scope=ctx.scope,
                   skip_static=bool(params.get("skip_static")))
    return _overview(_call(har.har_summary, result), ctx)


def _run_har_sanitize(params: Dict[str, Any], ctx: OpContext) -> Any:
    return _call(har.sanitize_har, _document(params))


# --------------------------------------------------------------------------- postman

def _postman_result(params: Mapping[str, Any], ctx: OpContext) -> ImportResult:
    return _call(postman.import_postman, _document(params),
                 environment=_mapping_param(params, "environment", flat=False),
                 variables=_mapping_param(params, "variables", flat=True), scope=ctx.scope)


def _run_postman_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    args = _request_args(params)
    return _import_payload(_postman_result(params, ctx), args, ctx)


def _run_postman_summary(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    return _overview(_call(postman.collection_summary, _postman_result(params, ctx)), ctx)


# --------------------------------------------------------------------------- collections_misc

_COLLECTION_FORMATS: Tuple[str, ...] = ("auto",) + tuple(
    name for name in collections_misc.FORMATS if name != "postman")


def _collection_result(text: str, fmt: str, variables: Optional[dict], scope: Any) -> ImportResult:
    if fmt == "auto":
        return _call(collections_misc.import_collection, text, variables=variables, scope=scope)
    if fmt == "insomnia":
        return _call(collections_misc.import_insomnia, text, environment=variables, scope=scope)
    if fmt == "http":
        return _call(collections_misc.import_http_file, text, variables=variables, scope=scope)
    if fmt == "bruno":
        return _call(collections_misc.import_bruno, {"request.bru": text},
                     environment=variables, scope=scope)
    if fmt == "thunder-client":
        result = _call(collections_misc.import_thunder_client, text, scope=scope)
    else:
        result = _call(collections_misc.import_openapi_like_curl_list, text, scope=scope)
    if variables is not None:
        result.warnings.append(f"variables are not used by the {fmt} importer")
    return result


def _run_collections_misc_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    args = _request_args(params)
    fmt = str(params.get("format") or "auto")
    result = _collection_result(_document(params), fmt,
                                _mapping_param(params, "variables", flat=True), ctx.scope)
    detected = result.meta.get("detected_format") if isinstance(result.meta, dict) else None
    return _import_payload(result, args, ctx, extra={"format": detected or fmt})


def _run_collections_misc_bruno(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    args = _request_args(params)
    files = _mapping_param(params, "files", flat=True)
    if not files:
        raise ToolkitError("parameter 'files' must be a non-empty JSON object of path to file text")
    result = _call(collections_misc.import_bruno, files,
                   environment=_mapping_param(params, "variables", flat=True), scope=ctx.scope)
    return _import_payload(result, args, ctx, extra={"format": "bruno"})


def _run_collections_misc_detect(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    detected = collections_misc.detect_collection_format(_document(params))
    return {"format": detected, "recognised": detected is not None,
            "known_formats": list(collections_misc.FORMATS)}


# --------------------------------------------------------------------------- burp_xml

def _run_burp_xml_items(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    args = _request_args(params)
    result = _call(burp_xml.import_burp_items, _document(params), scope=ctx.scope,
                   include_responses=False, allow_burp_dtd=bool(params.get("allow_burp_dtd")))
    return _import_payload(result, args, ctx)


def _run_burp_xml_issues(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    offset, limit = _paging(params)
    issues = _call(burp_xml.import_burp_issues, _document(params), scope=ctx.scope,
                   allow_burp_dtd=bool(params.get("allow_burp_dtd")))
    issues = issues if isinstance(issues, list) else []
    cuts = _Cuts()
    page = [_bounded(item, cuts, items=_REQUEST_ITEMS, chars=_ISSUE_CHARS)
            for item in issues[offset:offset + limit]]
    return {
        "source": burp_xml.SOURCE,
        "summary": _bounded(_call(burp_xml.burp_summary, issues), cuts),
        "page": _page_info(offset, limit, len(page), len(issues)),
        "issues": page,
        "scope_applied": ctx.scope is not None,
        "output_cuts": cuts.to_dict(),
        "note": _CANDIDATE_NOTE + " " + _NOTE,
    }


def _run_burp_xml_summary(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    text = _document(params)
    allow = bool(params.get("allow_burp_dtd"))
    fmt = burp_xml.detect_burp_format(text)
    if fmt == "items":
        data = _call(burp_xml.import_burp_items, text, scope=ctx.scope, allow_burp_dtd=allow)
    elif fmt == "issues":
        data = _call(burp_xml.import_burp_issues, text, scope=ctx.scope, allow_burp_dtd=allow)
    else:
        raise ToolkitError("not a Burp items or issues export (root element must be <items> or <issues>)")
    return _overview(_call(burp_xml.burp_summary, data), ctx, format=fmt)


# --------------------------------------------------------------------------- tool_output

_TOOL_CHOICES: Tuple[str, ...] = ("auto",) + tuple(tool_output.TOOLS)


def _run_tool_output_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    offset, limit = _paging(params)
    tool = str(params.get("tool") or "auto")
    parsed = _call(tool_output.import_tool_output, _document(params),
                   tool=None if tool == "auto" else tool, scope=ctx.scope)
    cuts = _Cuts()
    totals = {"hosts": len(parsed.hosts), "urls": len(parsed.urls), "findings": len(parsed.findings)}
    # Only the returned page is copied and redacted by the importer's own to_dict().
    view = dataclasses.replace(
        parsed,
        hosts=parsed.hosts[offset:offset + limit],
        urls=parsed.urls[offset:offset + limit],
        findings=parsed.findings[offset:offset + limit],
        skipped=parsed.skipped[:_MAX_SKIPPED],
        warnings=parsed.warnings[:_MAX_WARNINGS],
    ).to_dict(redact=True)
    payload: Dict[str, Any] = {"tool": str(parsed.tool), "summary": _bounded(parsed.summary(), cuts)}
    page: Dict[str, Any] = {"offset": offset, "limit": limit}
    for name, total in totals.items():
        entries = _bounded(view.get(name, []), cuts, items=max(limit, _REQUEST_ITEMS))
        payload[name] = entries
        page[name] = {"returned": len(entries), "total": total, "omitted": max(0, total - len(entries))}
    payload["page"] = page
    payload["skipped"] = _bounded(view.get("skipped", []), cuts)
    payload["skipped_omitted"] = max(0, len(parsed.skipped) - _MAX_SKIPPED)
    payload["skip_counts"] = _bounded(view.get("skip_counts", {}), cuts)
    payload["warnings"] = _bounded(view.get("warnings", []), cuts)
    payload["warnings_omitted"] = max(0, len(parsed.warnings) - _MAX_WARNINGS)
    payload["meta"] = _bounded(view.get("meta", {}), cuts)
    payload["scope_applied"] = ctx.scope is not None
    payload["output_cuts"] = cuts.to_dict()
    payload["note"] = _CANDIDATE_NOTE + " " + _NOTE
    return payload


def _run_tool_output_detect(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    detected = tool_output.detect_tool(_document(params))
    return {"tool": detected, "recognised": detected is not None,
            "known_tools": list(tool_output.TOOLS)}


# --------------------------------------------------------------------------- scope_import

_PLATFORMS: Tuple[str, ...] = ("auto", "hackerone", "hackerone-csv", "hackerone-json", "bugcrowd",
                               "intigriti", "yeswehack", "text")


def _proposal(params: Mapping[str, Any]) -> Any:
    platform = str(params.get("platform") or "auto")
    return _call(scope_import.parse_scope, _document(params),
                 platform=None if platform == "auto" else platform)


def _run_scope_import_parse(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    proposal = _proposal(params)
    cuts = _Cuts()
    return {
        "proposal": _bounded(proposal.to_dict(), cuts, items=_SCOPE_ITEMS),
        "applied": False,
        "output_cuts": cuts.to_dict(),
        "note": _PROPOSAL_NOTE,
    }


def _run_scope_import_diff(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    proposal = _proposal(params)
    # ctx.scope is only read here; the proposal is never turned into a Scope.
    diff = _call(scope_import.diff_scope, ctx.scope, proposal)
    cuts = _Cuts()
    described = proposal.to_dict()
    return {
        "active_scope": ctx.scope is not None,
        "diff": _bounded(diff, cuts, items=_SCOPE_ITEMS),
        "proposal": {
            "source": str(described.get("source", "")),
            "include": len(proposal.include),
            "exclude": len(proposal.exclude),
            "ports": _bounded(proposal.ports, cuts),
            "warnings": len(proposal.warnings),
            "rejected": len(proposal.rejected),
            "can_build_scope": bool(described.get("can_build_scope")),
            "needs_review": bool(described.get("needs_review")),
        },
        "applied": False,
        "output_cuts": cuts.to_dict(),
        "note": _PROPOSAL_NOTE,
    }


# --------------------------------------------------------------------------- examples

def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


_EX_OPENAPI = json.dumps({
    "openapi": "3.0.3",
    "info": {"title": "Example Shop API", "version": "1.0"},
    "servers": [{"url": "https://api.example.com/v1"}],
    "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
    "paths": {
        "/orders/{orderId}": {
            "get": {
                "operationId": "getOrder",
                "security": [{"bearerAuth": []}],
                "parameters": [{"name": "orderId", "in": "path", "required": True,
                                "schema": {"type": "integer"}}],
            },
            "delete": {
                "operationId": "deleteOrder",
                "parameters": [{"name": "orderId", "in": "path", "required": True,
                                "schema": {"type": "integer"}}],
            },
        },
        "/orders": {
            "post": {
                "operationId": "createOrder",
                "security": [{"bearerAuth": []}],
                "requestBody": {"content": {"application/json": {"schema": {
                    "type": "object",
                    "properties": {"sku": {"type": "string"}, "quantity": {"type": "integer"}},
                }}}},
            },
        },
    },
})

_EX_SDL = (
    "directive @auth(requires: Role = ADMIN) on FIELD_DEFINITION\n"
    "enum Role { ADMIN USER }\n"
    "type Order { id: ID! total: Float owner: User }\n"
    "type User { id: ID! name: String email: String @auth(requires: ADMIN) }\n"
    "type Query { me: User order(id: ID!): Order @auth(requires: USER) }\n"
    "type Mutation { cancelOrder(id: ID!): Boolean }\n"
)


def _har_entry(method: str, url: str, mime: str, body: Optional[str] = None) -> dict:
    request: Dict[str, Any] = {
        "method": method, "url": url, "httpVersion": "HTTP/1.1",
        "headers": [{"name": "Accept", "value": "application/json"}],
        "queryString": [], "cookies": [], "headersSize": -1, "bodySize": -1,
    }
    if body is not None:
        request["postData"] = {"mimeType": "application/json", "text": body}
    return {
        "startedDateTime": "2024-01-01T10:00:00.000Z", "time": 42, "request": request,
        "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1", "headers": [],
                     "cookies": [], "content": {"size": 2, "mimeType": mime}, "redirectURL": "",
                     "headersSize": -1, "bodySize": 2},
        "cache": {}, "timings": {"send": 1, "wait": 40, "receive": 1},
    }


_EX_HAR = json.dumps({"log": {
    "version": "1.2",
    "creator": {"name": "example-browser", "version": "1.0"},
    "entries": [
        _har_entry("GET", "https://app.example.com/api/orders?page=1", "application/json"),
        _har_entry("POST", "https://app.example.com/api/orders", "application/json",
                   json.dumps({"sku": "A-100", "quantity": 2})),
        _har_entry("GET", "https://app.example.com/static/logo.png", "image/png"),
    ],
}})

_EX_POSTMAN = json.dumps({
    "info": {"name": "Example Shop", "schema": postman.SCHEMA_V21},
    "variable": [{"key": "base", "value": "https://api.example.com"}],
    "item": [{"name": "Orders", "item": [
        {"name": "List orders", "request": {
            "method": "GET", "header": [{"key": "Accept", "value": "application/json"}],
            "url": "{{base}}/orders?page=1"}},
        {"name": "Create order", "request": {
            "method": "POST", "header": [{"key": "Content-Type", "value": "application/json"}],
            "body": {"mode": "raw", "raw": json.dumps({"sku": "{{sku}}", "quantity": 1})},
            "url": "{{base}}/orders"}},
    ]}],
})

_EX_HTTP_FILE = (
    "@base = https://api.example.com\n"
    "\n"
    "### List orders\n"
    "GET {{base}}/orders?page=1\n"
    "Accept: application/json\n"
    "\n"
    "### Create order\n"
    "POST {{base}}/orders\n"
    "Content-Type: application/json\n"
    "\n"
    "{\"sku\": \"A-100\", \"quantity\": 2}\n"
)

_EX_BRUNO = {
    "shop/orders/list.bru": (
        "meta {\n  name: List orders\n  type: http\n  seq: 1\n}\n\n"
        "get {\n  url: https://api.example.com/orders\n  body: none\n  auth: none\n}\n"
    ),
}

_EX_BURP_ITEMS = (
    "<?xml version=\"1.0\"?>\n"
    "<items burpVersion=\"2024.1\" exportTime=\"Mon Jan 01 10:00:00 UTC 2024\">\n"
    "<item><time>Mon Jan 01 10:00:00 UTC 2024</time>"
    "<url><![CDATA[https://app.example.com/api/orders?page=1]]></url>"
    "<host ip=\"192.0.2.10\">app.example.com</host><port>443</port><protocol>https</protocol>"
    "<method><![CDATA[GET]]></method><path><![CDATA[/api/orders?page=1]]></path>"
    "<extension>null</extension>"
    "<request base64=\"true\"><![CDATA["
    + _b64("GET /api/orders?page=1 HTTP/1.1\r\nHost: app.example.com\r\nAccept: application/json\r\n\r\n")
    + "]]></request><status>200</status><responselength>2</responselength>"
    "<mimetype>JSON</mimetype><response base64=\"true\"></response><comment></comment></item>\n"
    "</items>\n"
)

_EX_BURP_ISSUES = (
    "<?xml version=\"1.0\"?>\n"
    "<issues burpVersion=\"2024.1\" exportTime=\"Mon Jan 01 10:00:00 UTC 2024\">\n"
    "<issue><serialNumber>1001</serialNumber><type>5245344</type>"
    "<name><![CDATA[Frameable response (potential Clickjacking)]]></name>"
    "<host ip=\"192.0.2.10\">https://app.example.com</host>"
    "<path><![CDATA[/account]]></path><location><![CDATA[/account]]></location>"
    "<severity>Information</severity><confidence>Firm</confidence>"
    "<issueBackground><![CDATA[<p>The response can be framed by another origin.</p>]]></issueBackground>"
    "</issue>\n"
    "</issues>\n"
)

_EX_HTTPX = "\n".join(json.dumps(row) for row in (
    {"url": "https://app.example.com/login", "input": "app.example.com", "status_code": 200,
     "title": "Sign in", "tech": ["nginx"], "content_type": "text/html"},
    {"url": "https://api.example.com/", "input": "api.example.com", "status_code": 401,
     "content_type": "application/json"},
))

_EX_SCOPE = (
    "In scope:\n"
    "*.example.com\n"
    "api.example.org\n"
    "\n"
    "Out of scope:\n"
    "blog.example.com\n"
)


# --------------------------------------------------------------------------- catalogue

def _op(name: str, title: str, summary: str, run: Callable[[Dict[str, Any], OpContext], Any],
        params: Tuple[Param, ...], tags: Tuple[str, ...], example: Mapping[str, Any],
        returns: str = "json") -> Operation:
    return Operation(id=f"{_GROUP}.{name}", title=title, summary=summary, run=run, params=params,
                     returns=returns, tags=tags, example=example)


def operations() -> List[Operation]:
    """The offline import operations, in a stable order."""
    spec = _text_param("OpenAPI 3.x or Swagger 2.0 document (JSON, or YAML when PyYAML is installed).")
    sdl = _text_param("GraphQL schema as SDL text.")
    har_text = _text_param("HAR 1.2 document (JSON text).")
    collection = _text_param("Postman v2.0 / v2.1 collection or Insomnia v4 export (JSON text).")
    burp = _text_param("Burp Suite XML export.")
    skip_static = Param("skip_static", "boolean", default=True,
                        description="Skip GET / HEAD entries for images, fonts, stylesheets and media.")
    environment = Param("environment", "json",
                        description="Postman environment export or flat JSON object of values.")
    return [
        _op("openapi_import", "Import OpenAPI requests",
            "Parses an OpenAPI or Swagger document offline into redacted request templates, "
            "with skipped operations and warnings; nothing is sent.",
            _run_openapi_import, (spec, _BASE_URL, _LIMIT, _OFFSET, _BODY_CHARS),
            ("openapi", "swagger", "import", "requests"), {"text": _EX_OPENAPI, "limit": 10}),
        _op("openapi_inventory", "OpenAPI endpoint inventory",
            "Lists the operations an OpenAPI or Swagger document declares (parameters, body, "
            "declared security) offline, without building or sending requests.",
            _run_openapi_inventory, (spec, _BASE_URL, _LIMIT, _OFFSET),
            ("openapi", "swagger", "inventory", "endpoints"), {"text": _EX_OPENAPI}),
        _op("openapi_signals", "OpenAPI review signals",
            "Derives review-priority signals offline from what an OpenAPI or Swagger document "
            "declares; they are candidates for manual review, not findings.",
            _run_openapi_signals,
            (spec, _BASE_URL,
             Param("limit", "integer", default=_DEFAULT_SIGNALS,
                   description=f"Maximum signals returned, highest priority first (1 to {_MAX_SIGNALS}).")),
            ("openapi", "swagger", "signals", "review"), {"text": _EX_OPENAPI}, returns="signals"),
        _op("graphql_sdl_import", "Import GraphQL SDL",
            "Parses a GraphQL SDL schema offline into an inventory and, when an endpoint URL is "
            "given, redacted POST request templates per root field; nothing is sent.",
            _run_graphql_sdl_import,
            (sdl,
             Param("endpoint_url", "string", max_chars=_URL_CAP,
                   description="Absolute http(s) GraphQL endpoint URL used in the request templates."),
             Param("max_depth", "integer", default=2,
                   description="Selection depth of the generated queries (1 to 6)."),
             _LIMIT, _OFFSET, _BODY_CHARS),
            ("graphql", "sdl", "import", "requests"),
            {"text": _EX_SDL, "endpoint_url": "https://api.example.com/graphql"}),
        _op("graphql_sdl_summary", "GraphQL schema summary",
            "Summarises a GraphQL schema given as SDL text or introspection JSON offline: counts, "
            "root fields, custom scalars and directive names.",
            _run_graphql_sdl_summary,
            (_text_param("GraphQL schema as SDL text or an introspection JSON result."),),
            ("graphql", "sdl", "schema", "summary"), {"text": _EX_SDL}),
        _op("har_import", "Import HAR requests",
            "Parses a HAR capture offline into redacted requests, listing static, duplicate and "
            "out-of-scope entries as skipped; nothing is replayed.",
            _run_har_import, (har_text, skip_static, _LIMIT, _OFFSET, _BODY_CHARS),
            ("har", "capture", "import", "requests"), {"text": _EX_HAR}),
        _op("har_summary", "HAR capture summary",
            "Summarises a HAR capture offline: hosts, methods, status and content-type counts and "
            "an endpoint inventory with parameter names only.",
            _run_har_summary, (har_text, skip_static),
            ("har", "capture", "summary", "endpoints"), {"text": _EX_HAR}),
        _op("har_sanitize", "Sanitise HAR",
            "Returns a redacted copy of a HAR document offline (sensitive headers, cookies, "
            "secret-named fields, JWT-shaped strings); redaction is best effort, so read it "
            "before sharing.",
            _run_har_sanitize, (har_text,),
            ("har", "redact", "sanitise", "report"), {"text": _EX_HAR}),
        _op("postman_import", "Import Postman collection",
            "Parses a Postman collection (or Insomnia v4 export) offline into redacted request "
            "templates with variables substituted; scripts are never run and nothing is sent.",
            _run_postman_import, (collection, environment, _VARIABLES, _LIMIT, _OFFSET, _BODY_CHARS),
            ("postman", "collection", "import", "requests"),
            {"text": _EX_POSTMAN, "variables": {"sku": "A-100"}}),
        _op("postman_summary", "Postman collection summary",
            "Summarises a Postman collection offline: methods, hosts, auth types, body modes and "
            "unresolved variables, without secret values.",
            _run_postman_summary, (collection, environment, _VARIABLES),
            ("postman", "collection", "summary"), {"text": _EX_POSTMAN}),
        _op("collections_misc_import", "Import API-client collection",
            "Parses an Insomnia, Thunder Client, .http / .rest, single Bruno or curl-list document "
            "offline into redacted request templates; nothing is sent.",
            _run_collections_misc_import,
            (_text_param("Collection document: JSON export, .http / .rest text, one .bru file or curl commands."),
             Param("format", "enum", default="auto", choices=_COLLECTION_FORMATS,
                   description="Collection format; auto detects it (a Postman collection is detected too)."),
             _VARIABLES, _LIMIT, _OFFSET, _BODY_CHARS),
            ("collection", "insomnia", "http", "curl", "import"), {"text": _EX_HTTP_FILE}),
        _op("collections_misc_bruno", "Import Bruno collection",
            "Parses Bruno .bru files supplied as a JSON object of path to file text offline into "
            "redacted request templates; paths are labels only and no file is opened.",
            _run_collections_misc_bruno,
            (Param("files", "json", required=True,
                   description="JSON object mapping each .bru path (a label, never opened) to its text."),
             _VARIABLES, _LIMIT, _OFFSET, _BODY_CHARS),
            ("collection", "bruno", "import", "requests"), {"files": _EX_BRUNO}),
        _op("collections_misc_detect", "Detect collection format",
            "Reports offline which API-client collection format a document looks like, from its "
            "structure only.",
            _run_collections_misc_detect,
            (_text_param("Collection document to classify."),),
            ("collection", "detect", "format"), {"text": _EX_HTTP_FILE}),
        _op("burp_xml_items", "Import Burp items",
            "Parses a Burp 'Save items' XML export (proxy history or site map) offline into "
            "redacted requests; DTDs and entities are refused and nothing is sent.",
            _run_burp_xml_items, (burp, _ALLOW_DTD, _LIMIT, _OFFSET, _BODY_CHARS),
            ("burp", "xml", "import", "requests"), {"text": _EX_BURP_ITEMS}),
        _op("burp_xml_issues", "Import Burp issues",
            "Parses a Burp issues XML export offline into unverified candidate findings with "
            "redacted evidence outlines; severity is a review priority, not a verdict.",
            _run_burp_xml_issues, (burp, _ALLOW_DTD, _LIMIT, _OFFSET),
            ("burp", "xml", "issues", "candidates"), {"text": _EX_BURP_ISSUES}),
        _op("burp_xml_summary", "Burp export summary",
            "Counts hosts, methods, status classes or issue severities of a Burp items or issues "
            "XML export offline, without header values, query strings or bodies.",
            _run_burp_xml_summary, (burp, _ALLOW_DTD),
            ("burp", "xml", "summary"), {"text": _EX_BURP_ITEMS}),
        _op("tool_output_import", "Import recon tool output",
            "Parses the saved output of a recon tool (subfinder, httpx, nuclei, ffuf, nmap XML and "
            "others) offline into hosts, URLs and candidate findings; no tool is run.",
            _run_tool_output_import,
            (_text_param("Saved tool output: plain text, JSON lines, a JSON report or nmap XML."),
             Param("tool", "enum", default="auto", choices=_TOOL_CHOICES,
                   description="Tool that wrote the output; auto guesses it from a sample."),
             _LIMIT, _OFFSET),
            ("recon", "tools", "import", "hosts", "urls"), {"text": _EX_HTTPX}),
        _op("tool_output_detect", "Detect recon tool output",
            "Guesses offline which recon tool wrote a saved output, from a bounded sample.",
            _run_tool_output_detect,
            (_text_param("Saved tool output to classify."),),
            ("recon", "tools", "detect"), {"text": _EX_HTTPX}),
        _op("scope_import_parse", "Parse program scope",
            "Parses a published program scope (HackerOne, Bugcrowd, Intigriti, YesWeHack or plain "
            "text) offline into a scope proposal for review; nothing is saved or applied.",
            _run_scope_import_parse,
            (Param("text", "text", required=True, max_chars=scope_import.MAX_SCOPE_CHARS,
                   description="Published scope: CSV or JSON export, or pasted text / markdown."),
             Param("platform", "enum", default="auto", choices=_PLATFORMS,
                   description="Source format; auto detects it.")),
            ("scope", "program", "proposal", "review"), {"text": _EX_SCOPE}),
        _op("scope_import_diff", "Compare scope proposal",
            "Parses a published program scope offline and reports what the proposal would add or "
            "remove relative to the active workspace scope; nothing is saved or applied.",
            _run_scope_import_diff,
            (Param("text", "text", required=True, max_chars=scope_import.MAX_SCOPE_CHARS,
                   description="Published scope: CSV or JSON export, or pasted text / markdown."),
             Param("platform", "enum", default="auto", choices=_PLATFORMS,
                   description="Source format; auto detects it.")),
            ("scope", "program", "diff", "review"), {"text": _EX_SCOPE}),
    ]
