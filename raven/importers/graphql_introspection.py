"""Offline GraphQL introspection-result importer.

The counterpart of :mod:`raven.importers.graphql_sdl`. Where that module reads a
``schema.graphql`` file, this one reads the standard ``__schema`` introspection
*response* the researcher already captured against an authorized, in-scope
target (the JSON a ``query IntrospectionQuery { __schema { ... } }`` returns, or
the file a tool saved from one). It turns that JSON into the same two things the
SDL importer produces, so the rest of RAVEN works on it unchanged:

* a schema summary — the type/query/mutation/subscription counts *and* the names
  of the root operation fields, plus custom scalars and directive names; and
* one ready-to-edit POST request template per root query and mutation field,
  built with :func:`raven.analyzers.graphql_intel.build_query_skeleton`, when an
  in-scope ``endpoint_url`` is given.

Everything the summary reports is a review priority for a human, never a
verdict: a field that looks sensitive is only a place to look first.

Limits, stated plainly:

* Parse only. Nothing is fetched and nothing is sent. The ``endpoint_url`` is a
  label for request templates (data for the Repeater), never opened. URLs inside
  the schema (``@specifiedBy`` and the like) are treated as text and not
  followed.
* The JSON is untrusted input. Parsing is delegated to
  :func:`raven.analyzers.graphql_intel.parse_introspection`, which bounds the
  size, type/field/argument counts and nesting; a document past a cap is
  truncated (``truncated`` is set), not expanded.
* **Defensive: this importer never raises on bad input.** Malformed JSON, a
  missing ``__schema`` object, an oversize document or a schema it cannot parse
  are recorded in the returned :class:`ImportResult` (a warning plus a
  ``skipped`` entry) instead of raising.
* No operation is invented. Request templates mirror only the root fields the
  schema actually defines; subscriptions are inventoried in ``meta`` but get no
  HTTP template. Credential-looking descriptions and default values are already
  masked by the parser before they reach the summary.
"""
from __future__ import annotations

import json
import re
from typing import Any, Optional

from ..analyzers import graphql_intel
from ..analyzers.base import clip
from ..analyzers.graphql_intel import (
    GqlSchema,
    GraphqlError,
    build_query_skeleton,
    parse_introspection,
)
from ..scope import canonical_url
from .base import ImportResult, ImportedRequest, in_scope

__all__ = [
    "SOURCE",
    "MAX_INTROSPECTION_INPUT_CHARS",
    "MAX_TOTAL_BODY_CHARS",
    "MAX_META_ITEMS",
    "introspection_summary",
    "import_graphql_introspection",
]

SOURCE = "graphql-introspection"

# --- caps (schema-shape caps live in graphql_intel and are applied there) -----
MAX_INTROSPECTION_INPUT_CHARS = graphql_intel.MAX_INTROSPECTION_CHARS
MAX_TOTAL_BODY_CHARS = 8_000_000   # request templates of one import, in bytes
MAX_META_ITEMS = 1_000             # entries per name list in ``meta``
MAX_PLACEHOLDER_DEPTH = 3          # nested input objects in a variables placeholder
MAX_PLACEHOLDER_FIELDS = 30
MAX_PLACEHOLDER_NODES = 300
MAX_TYPE_WRAPPERS = graphql_intel.MAX_TYPE_WRAPPERS

_BUILTIN_SCALARS = frozenset({"Int", "Float", "String", "Boolean", "ID"})
_ROOT_DEFAULTS = ("query", "mutation", "subscription")
_PLACEHOLDER_SCALARS = {"Int": 0, "Float": 0.0, "Boolean": False}
_OPERATION_NAME_RE = re.compile(r"(?:query|mutation|subscription) ([_A-Za-z][_0-9A-Za-z]{0,300})")


def _capped(items: list) -> list:
    return items[:MAX_META_ITEMS]


# --- summary ---------------------------------------------------------------
def _root_types(schema: GqlSchema) -> list:
    """``[(operation, GqlType)]`` for each root type that exists and is an object."""
    out: list = []
    for operation, name in (("query", schema.query_type), ("mutation", schema.mutation_type),
                            ("subscription", schema.subscription_type)):
        gql_type = schema.get_type(name) if name else None
        if gql_type is not None and gql_type.kind == "OBJECT":
            out.append((operation, gql_type))
    return out


def _field_summary(item) -> dict:
    return {
        "name": item.name,
        "type": item.type,
        "args": [{"name": a.name, "type": a.type, "required": a.required} for a in item.args],
        "deprecated": item.is_deprecated,
    }


def introspection_summary(schema: GqlSchema) -> dict:
    """Counts, root operation field names, custom scalars and directive names of a schema.

    Works on any :class:`GqlSchema` built from an introspection result. Built-in
    scalars and introspection (``__``) types are left out of the counts. Raises
    ``TypeError`` for anything that is not a :class:`GqlSchema`.
    """
    if not isinstance(schema, GqlSchema):
        raise TypeError("introspection_summary expects a GqlSchema")
    user_types = [t for t in schema.types
                  if not t.name.startswith("__")
                  and not (t.kind == "SCALAR" and t.name in _BUILTIN_SCALARS)]
    by_kind: dict = {}
    deprecated = arguments = fields = input_fields = enum_values = 0
    for gql_type in user_types:
        by_kind[gql_type.kind] = by_kind.get(gql_type.kind, 0) + 1
        fields += len(gql_type.fields)
        input_fields += len(gql_type.input_fields)
        enum_values += len(gql_type.enum_values)
        deprecated += sum(1 for v in gql_type.enum_values if v.is_deprecated)
        deprecated += sum(1 for v in gql_type.input_fields if v.is_deprecated)
        for item in gql_type.fields:
            arguments += len(item.args)
            deprecated += int(item.is_deprecated) + sum(1 for a in item.args if a.is_deprecated)

    roots = dict(_root_types(schema))
    root_fields = {
        operation: [_field_summary(item) for item in roots[operation].fields] if operation in roots else []
        for operation in _ROOT_DEFAULTS
    }
    return {
        "counts": {
            "types": len(user_types),
            "objects": by_kind.get("OBJECT", 0),
            "interfaces": by_kind.get("INTERFACE", 0),
            "unions": by_kind.get("UNION", 0),
            "enums": by_kind.get("ENUM", 0),
            "input_objects": by_kind.get("INPUT_OBJECT", 0),
            "scalars": by_kind.get("SCALAR", 0),
            "fields": fields,
            "input_fields": input_fields,
            "arguments": arguments,
            "enum_values": enum_values,
            "deprecated": deprecated,
            "queries": len(root_fields["query"]),
            "mutations": len(root_fields["mutation"]),
            "subscriptions": len(root_fields["subscription"]),
            "directives": len(schema.directives),
        },
        "root_types": {
            "query": schema.query_type,
            "mutation": schema.mutation_type,
            "subscription": schema.subscription_type,
        },
        "root_fields": {op: _capped(root_fields[op]) for op in _ROOT_DEFAULTS},
        "query_names": _capped([item["name"] for item in root_fields["query"]]),
        "mutation_names": _capped([item["name"] for item in root_fields["mutation"]]),
        "subscription_names": _capped([item["name"] for item in root_fields["subscription"]]),
        "custom_scalars": _capped([t.name for t in user_types if t.kind == "SCALAR"]),
        "directive_names": _capped(list(schema.directives)),
        "truncated": schema.truncated,
    }


# --- request templates -----------------------------------------------------
class _Placeholders:
    """Typed placeholder values for the variables of one request template."""

    def __init__(self, schema: GqlSchema):
        self.schema = schema
        self.nodes = 0

    def value(self, type_text: str, depth: int = 0, path: tuple = ()) -> Any:
        self.nodes += 1
        text = type_text[:-1] if type_text.endswith("!") else type_text
        if text.startswith("[") and text.endswith("]"):
            if depth > MAX_TYPE_WRAPPERS + MAX_PLACEHOLDER_DEPTH:
                return []
            return [self.value(text[1:-1], depth + 1, path)]
        if text in _PLACEHOLDER_SCALARS:
            return _PLACEHOLDER_SCALARS[text]
        gql_type = self.schema.get_type(text)
        if gql_type is not None and gql_type.kind == "ENUM" and gql_type.enum_values:
            return gql_type.enum_values[0].name
        if gql_type is not None and gql_type.kind == "INPUT_OBJECT":
            if text in path or len(path) >= MAX_PLACEHOLDER_DEPTH or self.nodes > MAX_PLACEHOLDER_NODES:
                return {}
            inner = path + (text,)
            return {
                item.name: self.value(item.type, depth, inner)
                for item in gql_type.input_fields[:MAX_PLACEHOLDER_FIELDS]
            }
        return f"<{text}>"            # String, ID, custom scalars, unknown types


def _endpoint(endpoint_url: Any) -> str:
    if not isinstance(endpoint_url, str):
        raise ValueError("endpoint_url must be a string")
    try:
        return canonical_url(endpoint_url)
    except (ValueError, UnicodeError):
        raise ValueError(
            "endpoint_url must be an absolute http(s) URL without credentials") from None


def import_graphql_introspection(result: Any, *, endpoint_url: Optional[str] = None, scope=None,
                                 max_depth: int = 2) -> ImportResult:
    """Import a GraphQL schema given as an introspection-result JSON (or decoded ``dict``).

    ``result`` is the standard ``__schema`` introspection response: a ``dict``
    shaped ``{"data": {"__schema": ...}}`` or ``{"__schema": ...}``, or that same
    JSON as text / bytes. ``meta`` carries the inventory: counts, the root
    operation field names, custom scalars and directive names. Request templates
    are built only when ``endpoint_url`` is given and allowed by ``scope``: one
    POST per root query and mutation field, with a JSON body holding the
    ``query`` from ``graphql_intel.build_query_skeleton`` (``max_depth`` selection
    levels), a ``variables`` object of typed placeholders and the
    ``operationName``. Nothing is sent.

    This importer is defensive and never raises: malformed JSON, a missing
    ``__schema`` object, an oversize document or a schema that cannot be parsed
    are recorded in the returned :class:`ImportResult` (a warning and a
    ``skipped`` entry) rather than raised.
    """
    result_out = ImportResult(source=SOURCE)
    if isinstance(max_depth, bool) or not isinstance(max_depth, int):
        max_depth = 2                 # a bad max_depth is defaulted, not raised

    try:
        schema = parse_introspection(result)
    except GraphqlError as exc:
        result_out.warnings.append("introspection result could not be parsed: " + clip(str(exc), 200))
        result_out.skip("__schema", "unparsable introspection result")
        return result_out
    except (RecursionError, MemoryError):
        result_out.warnings.append("introspection result could not be parsed: it is too large or too nested")
        result_out.skip("__schema", "unparsable introspection result")
        return result_out

    meta = introspection_summary(schema)
    meta["format"] = "introspection-json"

    had_endpoint = endpoint_url is not None
    url = ""
    if had_endpoint:
        try:
            url = _endpoint(endpoint_url)
        except ValueError as exc:
            result_out.warnings.append(
                clip(str(exc), 200) + "; no request templates were built, the inventory is in meta")
    meta["endpoint_url"] = url.split("?", 1)[0] or None      # a query string may carry a key
    result_out.meta = meta

    if schema.truncated:
        result_out.warnings.append(
            "a size cap was reached while parsing: the schema inventory is truncated")

    roots = [(operation, root) for operation, root in _root_types(schema) if operation != "subscription"]
    if meta["counts"]["subscriptions"]:
        result_out.warnings.append(
            f"{meta['counts']['subscriptions']} subscription field(s) are listed in meta only: "
            "no HTTP request template is built for subscriptions")
    if not url:
        if had_endpoint:
            return result_out                 # the endpoint warning is already recorded
        result_out.warnings.append(
            "no endpoint_url was given, so no request templates were built; "
            "the schema inventory is in meta")
        return result_out
    if not in_scope(url, scope):
        result_out.skip(f"POST {url}", "out of scope")
        result_out.warnings.append(
            "endpoint_url is out of scope, so no request templates were built; "
            "the schema inventory is in meta")
        return result_out
    if not any(root.fields for _operation, root in roots):
        result_out.warnings.append(
            "the schema has no root query or mutation fields: no request templates")
        return result_out

    budget = MAX_TOTAL_BODY_CHARS
    exhausted = 0
    for operation, root in roots:
        for item in root.fields:
            label = f"{operation} {item.name}"
            if budget <= 0:
                exhausted += 1
                continue
            try:
                query = build_query_skeleton(schema, root.name, item.name, max_depth=max_depth)
            except GraphqlError as exc:
                result_out.skip(label, clip(str(exc), 200))
                continue
            placeholders = _Placeholders(schema)
            payload = {
                "query": query,
                "variables": {arg.name: placeholders.value(arg.type) for arg in item.args},
            }
            named = _OPERATION_NAME_RE.match(query)
            if named is not None:
                payload["operationName"] = named.group(1)
            body = json.dumps(payload)
            budget -= len(body)
            tags = ("graphql", operation) + (("deprecated",) if item.is_deprecated else ())
            result_out.requests.append(ImportedRequest(
                method="POST", url=url, headers={"Content-Type": "application/json"}, body=body,
                name=label, source=SOURCE, tags=tags))
    if exhausted:
        result_out.skip(f"{exhausted} root field(s)", "request template size budget reached")
    return result_out
