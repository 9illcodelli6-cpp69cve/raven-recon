"""Toolkit operations for the reflection map and the documented-versus-observed API comparison.

Group ``analyzers``: ``raven.analyzers.reflection_map`` (which request values come
back in a captured response, and in what output context) and
``raven.analyzers.shadow_api`` (differences between an API document and a list
of observed requests).

Contract of every operation in this module:

* It is OFFLINE.  It only reads, compares and caps data the operator already
  captured and passed in.  Nothing is sent, fetched, resolved, stored or
  applied, no request is built and no file is opened.  Parameters are data,
  never paths.
* It contains no payloads.  The markers are plain lower-case letters and
  digits; nothing here generates test strings, request variations or
  identifier ranges.
* Results are review candidates for a person: an observed reflection or a
  difference between two data sets.  They are a reading order, never a verdict.
  Every structured result says what was measured and carries ``limits``.
* ``ctx.scope`` is passed to the comparison unchanged, where it only labels
  hosts (``in_scope``).  It is never built, widened or edited from parameters,
  and the reflection operations do not read it at all.
* Credentials are not echoed.  The reflection map skips credential-named and
  credential-shaped request values and scrubs them from evidence; the wrapper
  additionally leaves the value previews of the traced inputs out of its
  output.  The comparison keeps query parameter *names* only and drops URL
  userinfo and matrix parameters.  Masking of other secrets that sit next to a
  reflection in the response is pattern based and best effort.
* Output is bounded: hits, candidates, signals, rows and pages are capped, the
  main list of a result is shortened further when one result would grow past
  the size budget, and every cut is reported (``truncated``, ``output_cuts``).

Notes on the wrapped modules (the modules themselves are not changed)
    * ``reflection_map.to_signals`` and ``render_markdown`` need the result
      object of ``find_reflections``, so the signal and Markdown operations
      take the same captured request and response and repeat the search.
    * The registry does not apply ``max_chars`` to ``json`` parameters; the
      wrapper measures the parsed document and observed list itself.
    * ``shadow_api.compare`` returns one row per observed host and
      ``read_openapi`` one host per listed URL; the wrapper caps both lists.
"""
from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlsplit

from raven.analyzers import reflection_map, shadow_api

from . import OpContext, Operation, Param, ToolkitError

__all__ = ["operations"]

_GROUP = "analyzers"

_OUTPUT_BUDGET = 1_200_000           # serialized characters of one result, below the registry cap

_URL_CHARS = 16_384
_BODY_CHARS = reflection_map.MAX_BODY_CHARS
_CONTENT_TYPE_CHARS = 256
_MARKER_NAMES = reflection_map.MAX_MARKERS
_MARKER_NAME_CHARS = 128
_PREFIX_CHARS = 8
_SEED_CHARS = 1_024
_DEFAULT_MIN_LENGTH = 4
_MAX_MIN_LENGTH = reflection_map.MAX_VALUE_CHARS
_DEFAULT_HITS = 200
_MAX_HITS = 500
_MAX_SIGNALS = reflection_map.MAX_SIGNALS
_MAX_ROWS = reflection_map.MAX_MARKDOWN_ROWS

_DOCUMENT_CHARS = 2_000_000
_OBSERVED_CHARS = 2_000_000
_DEFAULT_CANDIDATES = 100
_MAX_CANDIDATES = 500
_DEFAULT_API_SIGNALS = 100
_MAX_API_SIGNALS = 200
_DEFAULT_API_ROWS = 40
_MAX_API_ROWS = 200
_DEFAULT_LIMIT = 200
_MAX_LIMIT = 1_000
_MAX_OFFSET = 1_000_000
_HOST_ROWS = 200                     # documented or observed hosts returned in one result
_MAX_PATHS = 5_000                   # paths read by one collapse call
_PATH_CHARS = 8_192
_TEMPLATE_ROWS = 1_000

_READ_LIMITS = (
    "Only the supplied document is read; nothing is requested and no request is built.",
    "$ref is followed only for local path-item references; parameter and schema references "
    "are not resolved, so documented parameter lists can be incomplete.",
    "YAML text is not parsed: pass JSON text or a parsed object.",
    "A documented operation is a line of documentation; it says nothing about what a server does.",
)
_COLLAPSE_LIMITS = (
    "Only the supplied paths are read; nothing is requested and no request is built.",
    "Templates are heuristic: numeric, UUID, hex, date-like and long token segments collapse "
    "to {id}; a short opaque value in a path can stay visible.",
    "Query strings, fragments, hosts and URL userinfo are dropped; original paths are not returned.",
    "A template groups observations for reading; it says nothing about access rules.",
)


# --------------------------------------------------------------------------- parameters

def _int_in(params: Mapping[str, Any], name: str, low: int, high: int) -> int:
    value = params.get(name)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ToolkitError(f"parameter {name!r} must be between {low} and {high}")
    return value


def _text_or_none(params: Mapping[str, Any], name: str) -> Optional[str]:
    value = params.get(name)
    if not isinstance(value, str) or not value.strip():
        return None
    return value


def _headers_or_none(params: Mapping[str, Any], name: str) -> Optional[List[List[str]]]:
    value = params.get(name)
    return value if isinstance(value, list) and value else None


def _json_size(value: Any, cap: int) -> int:
    """Characters held by a parsed JSON value, counted until ``cap`` is passed."""
    total = 0
    stack = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            total += len(node) + 2
        elif isinstance(node, Mapping):
            total += 2
            for key, item in node.items():
                total += len(str(key)) + 4
                stack.append(item)
        elif isinstance(node, (list, tuple)):
            total += 2 + len(node)
            stack.extend(node)
        else:
            total += 8
        if total > cap:
            break
    return total


def _json_param(params: Mapping[str, Any], name: str, cap: int) -> Any:
    value = params.get(name)
    if value is None:
        raise ToolkitError(f"missing required parameter: {name}", "missing_parameter")
    if _json_size(value, cap) > cap:
        raise ToolkitError(f"parameter {name!r} is too large (limit {cap} characters)", "too_large")
    return value


def _call(func: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Run a wrapped function; its documented rejections become short ``invalid_input`` messages."""
    try:
        return func(*args, **kwargs)
    except ToolkitError:
        raise
    except ValueError as exc:
        text = " ".join(str(exc).split())[:240]
        raise ToolkitError(text or "the input was rejected") from None


def _fit(result: Dict[str, Any], key: str) -> Dict[str, Any]:
    """Shorten the list ``result[key]`` until the whole result fits the output budget."""
    rows = result.get(key)
    if not isinstance(rows, list):
        return result
    total = len(rows)
    while rows and len(json.dumps(result, ensure_ascii=False, default=str)) > _OUTPUT_BUDGET:
        rows = rows[: len(rows) // 2]
        result[key] = rows
    if len(rows) < total:
        result["truncated"] = True
        result["output_cuts"] = {key: {"returned": len(rows), "available": total}}
    return result


# --------------------------------------------------------------------------- reflection_map

def _run_reflection_map_markers(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    names = params.get("names")
    if not isinstance(names, list) or not names:
        raise ToolkitError("parameter 'names' must hold at least one parameter name")
    for name in names:
        if not isinstance(name, str) or len(name) > _MARKER_NAME_CHARS:
            raise ToolkitError(
                f"parameter 'names': each name is text of at most {_MARKER_NAME_CHARS} characters")
    prefix = params.get("prefix")
    seed = params.get("seed")
    markers = _call(reflection_map.make_markers, names,
                    prefix if isinstance(prefix, str) and prefix else "rvn",
                    seed=seed if isinstance(seed, str) else "")
    out = markers.to_dict()
    out["measured"] = ("One marker per supplied parameter name, derived from the name and the "
                       "seed; nothing was sent and no request was built.")
    out["limits"] = [
        "A marker is a tracing aid placed by hand in an authorised manual request; it tests nothing.",
        "The same names, prefix and seed always give the same markers; the seed is not returned.",
    ]
    return out


def _reflection_map(params: Mapping[str, Any], max_hits: int) -> Tuple[Any, Any]:
    """Collect the inputs of the captured request and locate them in the captured response."""
    url = _text_or_none(params, "url")
    body = _text_or_none(params, "body")
    headers = _headers_or_none(params, "headers")
    if url is None and body is None and headers is None:
        raise ToolkitError("supply the captured request: at least one of url, body or headers")
    response_body = params.get("response_body")
    if not isinstance(response_body, str):
        response_body = ""
    response_headers = _headers_or_none(params, "response_headers")
    if not response_body and response_headers is None:
        raise ToolkitError(
            "supply the captured response: at least one of response_body or response_headers")
    skip_common = params.get("skip_common")
    collected = _call(
        reflection_map.collect_inputs, url, body, _text_or_none(params, "content_type"), headers,
        min_length=_int_in(params, "min_length", 1, _MAX_MIN_LENGTH),
        skip_common=True if skip_common is None else bool(skip_common))
    result = _call(
        reflection_map.find_reflections, collected, response_body, response_headers,
        _text_or_none(params, "response_content_type"), max_hits=max_hits)
    return collected, result


def _run_reflection_map_find(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    collected, result = _reflection_map(params, _int_in(params, "max_hits", 1, _MAX_HITS))
    out = result.to_dict()
    notes = list(collected.notes)
    if not collected.inputs:
        notes.append("No request value was selected for tracing (see skipped_counts).")
    # Names and counts only: the value previews of the traced inputs are left out.
    out["request_inputs"] = {
        "count": len(collected.inputs),
        "skipped_counts": dict(sorted(collected.skipped_counts.items())),
        "truncated": bool(collected.truncated),
        "notes": notes,
    }
    return _fit(out, "hits")


def _run_reflection_map_signals(params: Dict[str, Any], ctx: OpContext) -> List[Any]:
    limit = _int_in(params, "max_signals", 1, _MAX_SIGNALS)
    _, result = _reflection_map(params, _MAX_HITS)
    return _call(reflection_map.to_signals, result, max_signals=limit)


def _run_reflection_map_markdown(params: Dict[str, Any], ctx: OpContext) -> str:
    rows = _int_in(params, "max_rows", 1, _MAX_ROWS)
    _, result = _reflection_map(params, _MAX_HITS)
    return _call(reflection_map.render_markdown, result, max_rows=rows)


# --------------------------------------------------------------------------- shadow_api

def _document(params: Mapping[str, Any]) -> Any:
    document = _json_param(params, "document", _DOCUMENT_CHARS)
    if not isinstance(document, (dict, list)):
        raise ToolkitError(
            "parameter 'document' must be an OpenAPI object or a list of {method, path} entries")
    return document


def _observed(params: Mapping[str, Any]) -> List[Any]:
    observed = _json_param(params, "observed", _OBSERVED_CHARS)
    if not isinstance(observed, list):
        raise ToolkitError("parameter 'observed' must be a list of {method, url} entries")
    return observed


def _report(params: Mapping[str, Any], ctx: OpContext, max_candidates: int) -> Any:
    # The scope comes from the context only; it labels hosts and is never built here.
    return _call(shadow_api.compare, _document(params), _observed(params),
                 scope=ctx.scope, max_candidates=max_candidates)


def _run_shadow_api_read(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    offset = _int_in(params, "offset", 0, _MAX_OFFSET)
    limit = _int_in(params, "limit", 1, _MAX_LIMIT)
    api = _call(shadow_api.read_openapi, _document(params))
    by_method: Dict[str, int] = {}
    by_auth: Dict[str, int] = {}
    deprecated = 0
    for op in api.operations:
        by_method[op.method] = by_method.get(op.method, 0) + 1
        by_auth[op.auth] = by_auth.get(op.auth, 0) + 1
        deprecated += bool(op.deprecated)
    page = [op.to_dict() for op in api.operations[offset:offset + limit]]
    out: Dict[str, Any] = {
        "measured": ("Documented operations read from the supplied document; nothing was "
                     "requested and no request was built."),
        "format": api.format,
        "hosts": list(api.hosts[:_HOST_ROWS]),
        "host_count": len(api.hosts),
        "hosts_complete": api.hosts_complete,
        "base_paths": list(api.base_paths),
        "base_known": api.base_known,
        "operation_count": len(api.operations),
        "by_method": dict(sorted(by_method.items())),
        "by_auth": dict(sorted(by_auth.items())),
        "deprecated_count": deprecated,
        "operations": page,
        "page": {"offset": offset, "limit": limit, "returned": len(page),
                 "total": len(api.operations)},
        "truncated": bool(api.truncated) or len(api.hosts) > _HOST_ROWS,
        "notes": list(api.notes),
        "limits": list(_READ_LIMITS),
    }
    return _fit(out, "operations")


def _run_shadow_api_compare(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    report = _report(params, ctx, _int_in(params, "max_candidates", 1, _MAX_CANDIDATES))
    out = report.to_dict()
    hosts = out.get("observed_hosts") or []
    out["observed_host_count"] = len(hosts)
    if len(hosts) > _HOST_ROWS:
        out["observed_hosts"] = hosts[:_HOST_ROWS]
        out["truncated"] = True
        out["truncated_parts"] = list(out.get("truncated_parts") or []) + ["observed_hosts"]
    out["documented_hosts"] = list(out.get("documented_hosts") or [])[:_HOST_ROWS]
    out["scope_supplied"] = ctx.scope is not None
    return _fit(out, "candidates")


def _run_shadow_api_signals(params: Dict[str, Any], ctx: OpContext) -> List[Any]:
    limit = _int_in(params, "max_signals", 1, _MAX_API_SIGNALS)
    report = _report(params, ctx, _MAX_CANDIDATES)
    return _call(shadow_api.to_signals, report, limit)


def _run_shadow_api_markdown(params: Dict[str, Any], ctx: OpContext) -> str:
    rows = _int_in(params, "max_rows", 1, _MAX_API_ROWS)
    report = _report(params, ctx, _MAX_CANDIDATES)
    return _call(shadow_api.render_markdown, report, rows)


def _path_only(raw: Any) -> Optional[str]:
    """The path of a supplied path or http(s) URL; ``None`` when it is neither."""
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text or len(text) > _PATH_CHARS or not text.isprintable():
        return None
    if text[:7].lower() == "http://" or text[:8].lower() == "https://":
        try:
            return urlsplit(text).path or "/"
        except ValueError:
            return None
    if text.startswith("/") and not text.startswith("//"):
        return text
    return None


def _run_shadow_api_collapse(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    paths = params.get("paths")
    if not isinstance(paths, list) or not paths:
        raise ToolkitError("parameter 'paths' must hold at least one path or URL")
    counts: Dict[str, int] = {}
    skipped = 0
    for raw in paths[:_MAX_PATHS]:
        path = _path_only(raw)
        if path is None:
            skipped += 1
            continue
        try:
            template = shadow_api.collapse_path(path)
        except ValueError:
            skipped += 1
            continue
        counts[template] = counts.get(template, 0) + 1
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    rows = [{"template": template, "count": count} for template, count in ordered[:_TEMPLATE_ROWS]]
    notes: List[str] = []
    if len(paths) > _MAX_PATHS:
        notes.append(f"Only the first {_MAX_PATHS} paths were read.")
    if len(ordered) > _TEMPLATE_ROWS:
        notes.append(f"Only the {_TEMPLATE_ROWS} most frequent templates are returned.")
    if skipped:
        notes.append(f"{skipped} entr{'y was' if skipped == 1 else 'ies were'} skipped: not a "
                     "path starting with / or an http(s) URL, too long, or not printable.")
    out: Dict[str, Any] = {
        "measured": ("Path templates of the supplied paths, with how many supplied paths fall "
                     "under each; nothing was requested and no request was built."),
        "templates": rows,
        "template_count": len(ordered),
        "paths_read": min(len(paths), _MAX_PATHS) - skipped,
        "skipped": skipped,
        "truncated": len(paths) > _MAX_PATHS or len(ordered) > _TEMPLATE_ROWS,
        "notes": notes,
        "limits": list(_COLLAPSE_LIMITS),
    }
    return _fit(out, "templates")


# --------------------------------------------------------------------------- examples

_EX_MARKER = "rvn" + "4f1c2a9d0b7e"
_EX_REFLECTION: Dict[str, Any] = {
    "url": "https://shop.example.com/search?q=" + _EX_MARKER + "&page=2",
    "headers": {"Accept": "text/html"},
    "response_headers": {"Content-Type": "text/html; charset=utf-8"},
    "response_body": (
        "<html><head><title>Search</title></head><body>"
        "<h1>Results for " + _EX_MARKER + "</h1>"
        '<input name="q" value="' + _EX_MARKER + '">'
        '<script>var term = "' + _EX_MARKER + '";</script>'
        "</body></html>"),
}
_EX_DOCUMENT: Dict[str, Any] = {
    "openapi": "3.0.3",
    "servers": [{"url": "https://api.example.com/v2"}],
    "security": [{"bearerAuth": []}],
    "paths": {
        "/users/{userId}": {"get": {"parameters": [{"name": "expand", "in": "query"}]}},
        "/orders": {"get": {}, "post": {}},
        "/orders/{orderId}": {"get": {}},
        "/health": {"get": {"security": []}},
    },
}
_EX_OBSERVED: List[Dict[str, Any]] = [
    {"method": "GET", "url": "https://api.example.com/v2/users/1001?expand=teams&debug=1",
     "status": 200, "source": "proxy", "authenticated": True},
    {"method": "DELETE", "url": "https://api.example.com/v2/orders/5512", "status": 204,
     "source": "proxy", "authenticated": True},
    {"method": "GET", "url": "https://api.example.com/v1/orders/5512", "status": 200,
     "source": "js"},
    {"method": "GET", "url": "https://api.example.com/v2/orders", "status": 200,
     "source": "proxy", "authenticated": False},
    {"method": "GET", "url": "https://api.example.com/v2/internal/export", "status": 403,
     "source": "js"},
    {"method": "GET", "url": "https://files.example.com/v2/orders/77", "status": 200,
     "source": "archive"},
]
_EX_COMPARE: Dict[str, Any] = {"document": _EX_DOCUMENT, "observed": _EX_OBSERVED}
_EX_PATHS = [
    "/api/v1/users/1001/orders/5512",
    "/api/v1/users/1002/orders/5513?expand=items",
    "https://api.example.com/api/v1/files/123e4567-e89b-12d3-a456-426614174000",
    "/api/v1/health",
]


# --------------------------------------------------------------------------- registry entries

_TAIL = "it builds no requests, contains no payloads and returns"


def _op(name: str, title: str, summary: str,
        run: Callable[[Dict[str, Any], OpContext], Any], params: Tuple[Param, ...],
        tags: Tuple[str, ...], example: Mapping[str, Any], returns: str = "json") -> Operation:
    return Operation(id=f"{_GROUP}.{name}", title=title, summary=summary, run=run, params=params,
                     returns=returns, tags=tags, example=example)


def operations() -> List[Operation]:
    """The operations of this module, in a stable order."""
    capture: Tuple[Param, ...] = (
        Param("url", "string", max_chars=_URL_CHARS,
              description="URL of the captured request; its query and path values are traced, it is never fetched."),
        Param("body", "text", max_chars=_BODY_CHARS,
              description="Body of the captured request (form fields or JSON text)."),
        Param("content_type", "string", max_chars=_CONTENT_TYPE_CHARS,
              description="Content type of the captured request; default is its Content-Type header."),
        Param("headers", "headers",
              description="Headers of the captured request; credential headers are skipped and scrubbed from evidence."),
        Param("response_body", "text", max_chars=_BODY_CHARS,
              description="Body of the captured response as text."),
        Param("response_headers", "headers",
              description="Headers of the captured response."),
        Param("response_content_type", "string", max_chars=_CONTENT_TYPE_CHARS,
              description="Content type of the captured response; default is its Content-Type header."),
        Param("min_length", "integer", default=_DEFAULT_MIN_LENGTH,
              description=f"Shortest request value that is traced (1 to {_MAX_MIN_LENGTH})."),
        Param("skip_common", "boolean", default=True,
              description="Leave out everyday values such as true, admin or plain numbers."),
    )
    document = Param("document", "json", required=True, max_chars=_DOCUMENT_CHARS,
                     description="OpenAPI 3 or Swagger 2 document (object or JSON text), or a list of {method, path} entries.")
    observed = Param("observed", "json", required=True, max_chars=_OBSERVED_CHARS,
                     description="JSON array of observed requests: {method, url, status, source, authenticated}; url is absolute http(s) or a path.")
    return [
        _op("reflection_map_markers", "Reflection markers",
            "Derives one harmless alphanumeric tracing marker per parameter name offline from "
            f"the name and a seed; {_TAIL} markers that help a person locate review "
            "candidates, never a verdict.",
            _run_reflection_map_markers,
            (Param("names", "list", required=True,
                   description=f"Parameter names, one marker each (first {_MARKER_NAMES} are used)."),
             Param("prefix", "string", default="rvn", max_chars=_PREFIX_CHARS,
                   description="Marker prefix: 1 to 8 lower-case letters or digits, starting with a letter."),
             Param("seed", "string", default="", max_chars=_SEED_CHARS,
                   description="Operator-chosen seed that makes the markers unique to one engagement; never returned.")),
            ("reflection", "markers", "tracing"),
            {"names": ["q", "page", "redirect"], "prefix": "rvn", "seed": "engagement-1"}),
        _op("reflection_map_find", "Reflection map",
            "Lists offline where the values of one captured request come back in its captured "
            f"response and in which output context; {_TAIL} review candidates for a person, "
            "never a verdict.",
            _run_reflection_map_find,
            capture + (
                Param("max_hits", "integer", default=_DEFAULT_HITS,
                      description=f"Maximum reflections returned (1 to {_MAX_HITS})."),),
            ("reflection", "response", "context", "review"),
            _EX_REFLECTION),
        _op("reflection_map_signals", "Reflection signals",
            "Turns the offline reflection map of one captured request and response into a "
            f"bounded, sorted list of review signals; {_TAIL} review candidates for a person, "
            "never a verdict.",
            _run_reflection_map_signals,
            capture + (
                Param("max_signals", "integer", default=_MAX_SIGNALS,
                      description=f"Maximum signals returned (1 to {_MAX_SIGNALS})."),),
            ("reflection", "signals", "review"),
            _EX_REFLECTION, returns="signals"),
        _op("reflection_map_markdown", "Reflection map (Markdown)",
            "Renders the offline reflection map of one captured request and response as compact "
            f"Markdown with its limits listed; {_TAIL} review candidates for a person, never a "
            "verdict.",
            _run_reflection_map_markdown,
            capture + (
                Param("max_rows", "integer", default=_MAX_ROWS,
                      description=f"Maximum table rows (1 to {_MAX_ROWS})."),),
            ("reflection", "markdown", "notes"),
            _EX_REFLECTION, returns="text"),
        _op("shadow_api_read", "Read API document",
            "Reads a supplied OpenAPI or Swagger document, or a method and path list, offline "
            f"into its documented operations, hosts and base paths; {_TAIL} the listing that "
            "review candidates are later ranked from, never a verdict.",
            _run_shadow_api_read,
            (document,
             Param("limit", "integer", default=_DEFAULT_LIMIT,
                   description=f"Maximum operations returned (1 to {_MAX_LIMIT})."),
             Param("offset", "integer", default=0,
                   description="Operations to skip before the returned page (for paging).")),
            ("openapi", "documentation", "endpoints"),
            {"document": _EX_DOCUMENT}),
        _op("shadow_api_compare", "Documented versus observed API",
            "Compares a supplied API document with a supplied list of observed requests offline "
            f"and ranks the differences, labelling hosts with the workspace scope; {_TAIL} "
            "review candidates for a person, never a verdict.",
            _run_shadow_api_compare,
            (document, observed,
             Param("max_candidates", "integer", default=_DEFAULT_CANDIDATES,
                   description=f"Maximum review candidates returned (1 to {_MAX_CANDIDATES}).")),
            ("openapi", "endpoints", "compare", "review"),
            _EX_COMPARE),
        _op("shadow_api_signals", "API difference signals",
            "Turns the offline comparison of a supplied API document with supplied observed "
            f"requests into a bounded, sorted list of review signals; {_TAIL} review candidates "
            "for a person, never a verdict.",
            _run_shadow_api_signals,
            (document, observed,
             Param("max_signals", "integer", default=_DEFAULT_API_SIGNALS,
                   description=f"Maximum signals returned (1 to {_MAX_API_SIGNALS}).")),
            ("openapi", "endpoints", "signals", "review"),
            _EX_COMPARE, returns="signals"),
        _op("shadow_api_markdown", "API differences (Markdown)",
            "Renders the offline comparison of a supplied API document with supplied observed "
            f"requests as compact Markdown with coverage, notes and limits; {_TAIL} review "
            "candidates for a person, never a verdict.",
            _run_shadow_api_markdown,
            (document, observed,
             Param("max_rows", "integer", default=_DEFAULT_API_ROWS,
                   description=f"Maximum candidate rows (1 to {_MAX_API_ROWS}).")),
            ("openapi", "endpoints", "markdown", "notes"),
            _EX_COMPARE, returns="text"),
        _op("shadow_api_collapse", "Collapse paths to templates",
            "Groups supplied URL paths offline into path templates with identifier-like segments "
            f"replaced by {{id}}; {_TAIL} a grouping that helps a person pick review "
            "candidates, never a verdict.",
            _run_shadow_api_collapse,
            (Param("paths", "list", required=True,
                   description=f"Paths starting with / or http(s) URLs, one per line (first {_MAX_PATHS} are read)."),),
            ("paths", "templates", "endpoints"),
            {"paths": _EX_PATHS}),
    ]
