"""Local API handlers for the offline toolkit (``raven.toolkit``).

Two pure functions sit between a caller (the HTTP routes in ``server.py``, or
any other in-process surface) and the toolkit registry:

* ``handle_toolkit_operations(query)``  ->  ``GET  /api/v7/toolkit/operations``
* ``handle_toolkit_run(payload)``       ->  ``POST /api/v7/toolkit/run``

Both return ``(data, http_status)`` and never raise.  They do not know about
sockets, headers, tokens or the request handler class: authentication, the
Host check and the Origin check stay in ``server.py`` and run BEFORE these
functions are reached.

Limits
------
* Offline only.  Nothing here sends traffic, starts a process or touches the
  filesystem; an operation only transforms the data the caller supplied.
* ``scope`` is read-only context handed to ``OpContext``.  It comes from the
  caller (the active workspace), never from the request body, and nothing in
  this module widens or edits it.
* ``actor`` also comes from the caller, never from the request body.
* Strings inside an operation's result can be target-controlled.  They are
  returned as JSON data; a UI or a model that shows them must escape them.
* ``summarize_call`` is the only helper meant for logs.  It reports ids,
  counts and sizes, never parameter values, result values or error messages
  (all of which may hold secrets or hostile text).
"""
from __future__ import annotations

import re
from typing import Any, Dict, Mapping, Optional, Tuple

from .. import toolkit

__all__ = [
    "ALLOWED_RUN_KEYS", "ACTORS", "MAX_OPERATION_ID_CHARS", "STATUS_BY_ERROR_CODE",
    "status_for", "handle_toolkit_operations", "handle_toolkit_run", "summarize_call",
]

ALLOWED_RUN_KEYS: Tuple[str, ...] = ("operation", "params")
ACTORS: Tuple[str, ...] = ("local", "agent", "cli")
MAX_OPERATION_ID_CHARS = 128
_MAX_GROUP_CHARS = 64

# Every error code that is not listed here maps to 400.
STATUS_BY_ERROR_CODE: Dict[str, int] = {
    "unknown_operation": 404,
    "operation_failed": 500,
    "too_large": 413,
}

# What may appear in a log line.  Anything else is replaced by a fixed marker,
# so a request can never write its own text (or a line break) into a log.
_SAFE_ID_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}(\.[a-z][a-z0-9_]{0,63}){1,3}$")
_SAFE_CODE_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_MAX_SIZE_NODES = 500_000


def _error(code: str, message: str, operation: Optional[str] = None) -> Dict[str, Any]:
    """An error envelope in the registry's own shape."""
    return {"ok": False, "operation": operation, "error": {"code": code, "message": message}}


def status_for(envelope: Any) -> int:
    """HTTP status for a ``run_operation`` envelope."""
    if not isinstance(envelope, Mapping):
        return 500
    ok = envelope.get("ok")
    if ok is True:
        return 200
    if ok is not False:
        return 500
    error = envelope.get("error")
    code = error.get("code") if isinstance(error, Mapping) else None
    return STATUS_BY_ERROR_CODE.get(code, 400) if isinstance(code, str) else 400


def _group_from_query(query: Any) -> Tuple[Optional[str], Optional[str]]:
    """Return ``(group, problem)``.  Accepts a plain dict or ``parse_qs`` output."""
    if query is None:
        return None, None
    if not isinstance(query, Mapping):
        return None, "query must be an object"
    value = query.get("group")
    if isinstance(value, (list, tuple)):
        if len(value) > 1:
            return None, "group was given more than once"
        value = value[0] if value else None
    if value is None or value == "":
        return None, None
    if not isinstance(value, str):
        return None, "group must be a string"
    if len(value) > _MAX_GROUP_CHARS:
        return None, "group is too long"
    return value, None


def handle_toolkit_operations(query: Optional[dict] = None, *, scope: Any = None) -> Tuple[Dict[str, Any], int]:
    """List the registered operations, optionally only one group.

    ``query`` may hold ``group``; every other key is ignored, as the other
    GET routes ignore unknown query parameters.  A well-formed group that
    matches nothing gives an empty list with status 200.  ``scope`` is
    accepted so every surface calls both handlers the same way; listing
    operations does not depend on it.
    """
    group, problem = _group_from_query(query)
    if problem:
        return _error("invalid_request", problem), 400
    try:
        data = dict(toolkit.describe_all(group))
        data["load_errors"] = toolkit.load_errors()
    except Exception as exc:  # a broken registration must not take the caller down
        return _error("operation_failed", f"the operation list is unavailable ({type(exc).__name__})"), 500
    return data, 200


def handle_toolkit_run(payload: dict, *, scope: Any = None, actor: str = "local") -> Tuple[Dict[str, Any], int]:
    """Run one offline operation and return ``(envelope, http_status)``.

    ``payload`` is the decoded JSON body: ``{"operation": "<id>", "params": {...}}``.
    ``operation`` must be a string, ``params`` an object or absent, and no
    other top-level key is accepted.
    """
    if not isinstance(payload, Mapping):
        return _error("invalid_request", "the request body must be a JSON object"), 400
    unknown = sorted(str(key)[:40] for key in payload if key not in ALLOWED_RUN_KEYS)
    if unknown:
        shown = ", ".join(repr(name) for name in unknown[:5])
        return _error("invalid_request", f"unknown field(s): {shown}"), 400
    if "operation" not in payload:
        return _error("invalid_request", "missing field: operation"), 400
    op_id = payload["operation"]
    if not isinstance(op_id, str):
        return _error("invalid_request", "operation must be a string"), 400
    if not op_id:
        return _error("invalid_request", "operation must not be empty"), 400
    if len(op_id) > MAX_OPERATION_ID_CHARS:
        return _error("invalid_request", "operation id is too long"), 400
    params: Any = {}
    if "params" in payload:
        params = payload["params"]
        if not isinstance(params, Mapping):
            return _error("invalid_request", "params must be an object", op_id), 400
    context = toolkit.OpContext(scope=scope, actor=actor if actor in ACTORS else "local")
    try:
        envelope = toolkit.run_operation(op_id, params, context=context)
    except Exception as exc:  # run_operation promises not to raise; stay safe if it does
        envelope = _error("operation_failed", f"the operation failed ({type(exc).__name__})", op_id)
    if not isinstance(envelope, dict) or not isinstance(envelope.get("ok"), bool):
        envelope = _error("operation_failed", "the operation returned a malformed envelope", op_id)
    return envelope, status_for(envelope)


def _approx_chars(value: Any) -> int:
    """Rough size of a JSON-like value: string lengths plus 8 per other leaf.

    Iterative and node-bounded, so a deep or huge value cannot exhaust the
    stack or stall a log line.
    """
    total = 0
    seen = 0
    stack = [value]
    while stack and seen < _MAX_SIZE_NODES:
        item = stack.pop()
        seen += 1
        if isinstance(item, str):
            total += len(item)
        elif isinstance(item, (bytes, bytearray)):
            total += len(item)
        elif isinstance(item, Mapping):
            for key, child in item.items():
                total += len(key) if isinstance(key, str) else 8
                stack.append(child)
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
        else:
            total += 8
    return total


def summarize_call(payload: Any, envelope: Any) -> Dict[str, Any]:
    """A log-safe summary of one run call.

    Holds the operation id, the outcome, the error code, the elapsed time and
    sizes.  It never holds a parameter name or value, a result value or an
    error message.  An id or code that is not a plain identifier is replaced
    by ``"<invalid>"`` so request text cannot reach a log through it.
    """
    env = envelope if isinstance(envelope, Mapping) else {}
    body = payload if isinstance(payload, Mapping) else {}
    op_id = env.get("operation")
    if not isinstance(op_id, str):
        op_id = body.get("operation")
    if not isinstance(op_id, str):
        operation: Optional[str] = None
    elif _SAFE_ID_RE.match(op_id):
        operation = op_id
    else:
        operation = "<invalid>"
    ok = env.get("ok") is True
    error = env.get("error")
    code = error.get("code") if isinstance(error, Mapping) else None
    if ok:
        error_code: Optional[str] = None
    elif isinstance(code, str) and _SAFE_CODE_RE.match(code):
        error_code = code
    else:
        error_code = "<invalid>"
    elapsed = env.get("elapsed_ms")
    params = body.get("params")
    return {
        "operation": operation,
        "ok": ok,
        "error_code": error_code,
        "status": status_for(envelope),
        "elapsed_ms": elapsed if isinstance(elapsed, int) and not isinstance(elapsed, bool) else None,
        "param_count": len(params) if isinstance(params, Mapping) else 0,
        "input_chars": _approx_chars(params) if isinstance(params, Mapping) else 0,
        "output_chars": _approx_chars(env.get("result")) if ok else 0,
        "truncated": env.get("truncated") is True,
    }
