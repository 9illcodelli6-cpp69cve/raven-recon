"""Toolkit operations for the upload and download review (``raven.analyzers.upload_review``).

Group ``analyzers``.  Three operations over the same input, captured exchanges
the operator supplies as data:

* ``analyzers.upload_review_analyze``: the full review as JSON, with the ranked
  observations paged;
* ``analyzers.upload_review_signals``: the observations as review signals;
* ``analyzers.upload_review_markdown``: a compact Markdown report.

Contract of every operation in this module:

* It only READS what the operator captured and pasted in.  Nothing is sent,
  fetched or stored, no file is opened, and the workspace scope is neither read
  nor changed.  Parameters are data, never paths.
* The wrapped module keeps no part body, drops URL query values and userinfo,
  never reads credential header values and masks long or token-shaped path
  segments.  The wrapper adds no second masking pass; filenames, labels and
  parameter names are shown as captured.
* Output is bounded: observations are paged, the parts listed per exchange are
  capped, and one result has a total size budget.  Every cut is counted in
  ``output_cuts``.
* Observations are review candidates for a person, never a verdict.
"""
from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Mapping, Tuple

from raven.analyzers import upload_review

from . import OpContext, Operation, Param, ToolkitError

__all__ = ["operations"]

_GROUP = "analyzers"

_DEFAULT_LIMIT = 100
_MAX_LIMIT = 500
_MAX_OFFSET = 100_000
_MAX_SIGNALS = 1_000
_MAX_ROWS = 500
_OUTPUT_BUDGET = 1_200_000           # serialized characters of one result, below the registry cap
_PART_STEPS = (25, 10, 3, 0)         # parts listed per exchange; lowered until the result fits

_NOTE = ("Read offline from the supplied exchanges; nothing was sent, fetched or stored. "
         "Observations are review candidates for a person to check by hand, not a verdict.")

_EXAMPLE_EXCHANGES: List[Dict[str, Any]] = [{
    "label": "avatar upload",
    "request": {
        "method": "POST",
        "url": "https://app.example.com/api/avatar",
        "headers": {"Content-Type": "multipart/form-data; boundary=test-boundary"},
        "parts": [{"name": "file", "filename": "test-image.png", "content_type": "image/png",
                   "size": 2048, "magic_hex": "89504e470d0a1a0a"}],
    },
    "response": {
        "status": 201,
        "headers": {"Content-Type": "application/json"},
        "body": '{"url": "/media/users/1042/test-image.png", "width": 64, "height": 64}',
    },
    "retrieval": {
        "url": "https://app.example.com/media/users/1042/test-image.png",
        "status": 200,
        "headers": {"Content-Type": "image/png", "Cache-Control": "public, max-age=3600"},
        "authenticated": False,
    },
}]


# --------------------------------------------------------------------------- parameters

def _int_in(params: Mapping[str, Any], name: str, low: int, high: int) -> int:
    value = params.get(name)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ToolkitError(f"parameter {name!r} must be between {low} and {high}")
    return value


def _review(params: Mapping[str, Any], ctx: OpContext) -> upload_review.UploadReview:
    """Run the wrapped analysis; its documented rejections become ``invalid_input`` messages."""
    exchanges = params.get("exchanges")
    if not isinstance(exchanges, (dict, list)):
        raise ToolkitError("parameter 'exchanges' must be an object or a list of objects")
    if isinstance(exchanges, dict) and isinstance(exchanges.get("exchanges"), list):
        exchanges = exchanges["exchanges"]
    if isinstance(exchanges, list) and not exchanges:
        raise ToolkitError("parameter 'exchanges' holds no exchange")
    now = ctx.now
    if isinstance(now, bool) or not isinstance(now, (int, float)):
        now = None
    try:
        return upload_review.analyze(exchanges, now=now)
    except ToolkitError:
        raise
    except ValueError as exc:
        # The module's messages name a position and a rule, never a value from the input.
        raise ToolkitError(str(exc)[:240] or "the input was rejected") from None


def _size(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False))


def _exchange(item: upload_review.ExchangeReview, keep_parts: int) -> Dict[str, Any]:
    shown = item.to_dict()
    shown["observation_count"] = len(shown.pop("observations"))
    parts = shown["parts"]
    shown["part_count"] = len(parts)
    shown["parts"] = parts[:keep_parts]
    return shown


def _summary(item: upload_review.ExchangeReview) -> Dict[str, Any]:
    return {"index": item.index, "label": item.label, "upload_kind": item.upload_kind,
            "status": item.status, "part_count": len(item.parts),
            "retrieval_count": len(item.retrievals), "observation_count": len(item.observations),
            "truncated": item.truncated}


# --------------------------------------------------------------------------- operations

def _run_analyze(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    offset = _int_in(params, "offset", 0, _MAX_OFFSET)
    limit = _int_in(params, "limit", 1, _MAX_LIMIT)
    review = _review(params, ctx)
    total = len(review.observations)
    page = [obs.to_dict() for obs in review.observations[offset:offset + limit]]
    cuts = {"parts": 0, "exchange_detail": 0, "observations": 0}
    payload: Dict[str, Any] = {
        "analyzer": upload_review.ANALYZER,
        "measured": dict(review.measured),
        "observations": page,
        "page": {},
        "exchanges": [],
        "notes": list(review.notes),
        "limits": list(review.limits),
        "truncated": review.truncated,
        "sent": False,
        "output_cuts": cuts,
        "note": _NOTE,
    }
    fixed = _size(payload)
    for keep in _PART_STEPS:
        exchanges = [_exchange(item, keep) for item in review.exchanges]
        if fixed + _size(exchanges) <= _OUTPUT_BUDGET:
            cuts["parts"] = sum(max(0, len(item.parts) - keep) for item in review.exchanges)
            break
    else:
        exchanges = [_summary(item) for item in review.exchanges]
        cuts["parts"] = sum(len(item.parts) for item in review.exchanges)
        cuts["exchange_detail"] = len(exchanges)
        while page and fixed + _size(exchanges) > _OUTPUT_BUDGET:
            # Lowest ranked rows of the page go first; the caller can page for them.
            dropped = max(1, len(page) // 4)
            cuts["observations"] += dropped
            del page[-dropped:]
            fixed = _size(payload)
    payload["exchanges"] = exchanges
    payload["page"] = {"offset": offset, "limit": limit, "returned": len(page), "total": total,
                       "omitted": max(0, total - len(page))}
    return payload


def _run_signals(params: Dict[str, Any], ctx: OpContext) -> List[Any]:
    limit = _int_in(params, "limit", 1, _MAX_SIGNALS)
    return upload_review.to_signals(_review(params, ctx), limit=limit)


def _run_markdown(params: Dict[str, Any], ctx: OpContext) -> str:
    rows = _int_in(params, "max_rows", 1, _MAX_ROWS)
    return upload_review.render_markdown(_review(params, ctx), max_rows=rows)


def _op(name: str, title: str, summary: str, run: Callable[[Dict[str, Any], OpContext], Any],
        params: Tuple[Param, ...], tags: Tuple[str, ...], example: Mapping[str, Any],
        returns: str = "json") -> Operation:
    return Operation(id=f"{_GROUP}.{name}", title=title, summary=summary, run=run, params=params,
                     returns=returns, tags=tags, example=example)


def operations() -> List[Operation]:
    """The operations of this module, in a stable order."""
    exchanges = Param(
        "exchanges", "json", required=True,
        description="Captured exchanges: one object or a list, each with request (method, url, "
                    "headers, body text or parts), response (status, headers, body) and "
                    "optional retrieval (url, status, headers, magic_hex, authenticated).")
    return [
        _op("upload_review_analyze", "Review uploads and downloads",
            "Reviews captured file upload and retrieval exchanges offline (part headers, type "
            "agreement, stored location and naming, retrieval headers, download parameters) and "
            "returns ranked review candidates; nothing is sent and nothing is a verdict.",
            _run_analyze,
            (exchanges,
             Param("limit", "integer", default=_DEFAULT_LIMIT,
                   description=f"Maximum observations returned (1 to {_MAX_LIMIT})."),
             Param("offset", "integer", default=0,
                   description="Observations to skip before the returned page (for paging).")),
            ("upload", "download", "files", "review"), {"exchanges": _EXAMPLE_EXCHANGES}),
        _op("upload_review_signals", "Upload review signals",
            "Turns captured file upload and retrieval exchanges offline into a sorted list of "
            "review signals with reasons; review priorities for a person, never a verdict.",
            _run_signals,
            (exchanges,
             Param("limit", "integer", default=200,
                   description=f"Maximum signals returned (1 to {_MAX_SIGNALS}).")),
            ("upload", "download", "signals", "review"), {"exchanges": _EXAMPLE_EXCHANGES},
            returns="signals"),
        _op("upload_review_markdown", "Upload review report",
            "Renders an offline review of captured file upload and retrieval exchanges as a "
            "compact Markdown report (review candidates, type agreement table, notes, limits).",
            _run_markdown,
            (exchanges,
             Param("max_rows", "integer", default=50,
                   description=f"Maximum rows per table (1 to {_MAX_ROWS}).")),
            ("upload", "download", "markdown", "report"), {"exchanges": _EXAMPLE_EXCHANGES},
            returns="text"),
    ]
