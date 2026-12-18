"""Toolkit operations for the access-review analyzers of the hunter workflow.

Group ``analyzers``: the access-control matrix (``raven.analyzers.authz_matrix``),
the identifier format classifier (``raven.analyzers.id_patterns``) and the object
property gap review (``raven.analyzers.mass_assignment``).

Contract of every operation in this module:

* It only READS, COMPARES and RANKS data the operator already captured and
  supplied as parameters.  Nothing is sent or fetched, no request is built, no
  value to try is proposed, no file is opened and the workspace scope is never
  changed.  Parameters are data, never paths.
* Every result is a set of review candidates that ranks what a person reads
  first.  It is never a verdict about the target, and "not seen" only means the
  supplied capture does not hold it.  Each result carries what was measured and
  the notes and limits of the wrapped module, plus one ``note`` of the wrapper.
* ``ctx.scope`` is passed to the access-control matrix only, where it labels
  rows ``in_scope`` and keeps out-of-scope rows out of the candidates.  It is
  read, never built, widened or edited; a context scope that is not a scope
  object is refused instead of being turned into one.  The identifier and
  property operations do not read it.
* ``ctx.now`` is passed to the identifier classifier, where it only tightens
  the plausibility window of embedded timestamps.  No clock is read.
* Structured input (observations, exchanges, sample values) arrives as JSON
  with a size cap and a nesting cap that are checked before a wrapped function
  runs.  A JSON string is parsed by the registry.
* Output is bounded: lists are cut to a requested number of entries and to a
  size budget, and every cut is reported next to the list (``*_total``,
  ``*_omitted``).

Masking, on top of what the wrapped modules do themselves (best effort):

* The matrix never returns body text or header values; excerpts stay off.
  Identity, owner and role labels that are shaped like a credential are refused,
  because the matrix repeats labels in its output.
* The identifier operations mask the display of opaque values (random-looking,
  hex, encoded or unrecognised text) from 16 characters on; the module itself
  masks them from 32.  Structured identifiers (integers, UUIDs, ULIDs, object
  ids and similar) are shown, because they are what is being reviewed.
  A key name that holds a long run of mixed letters and digits (a body keyed
  by a token) is replaced with ``{key}`` in key paths and signal evidence.
* The property review never returns values; samples stay off.
* Not detected: a secret used as a URL path segment or under a query name that
  does not read as a credential name, and a secret shorter than the masking
  thresholds.  Read a result before sharing it.
"""
from __future__ import annotations

import json
import math
import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from raven.analyzers import authz_matrix, id_patterns, mass_assignment
from raven.analyzers.base import clip, redact
from raven.importers.base import in_scope

from . import OpContext, Operation, Param, ToolkitError

__all__ = ["operations"]

_GROUP = "analyzers"

_JSON_CAP = 2_000_000                # characters of one structured parameter
_DOC_CAP = 200_000                   # characters of a documented field list
_SAMPLES_CAP = 500_000               # characters of a list of sample values
_MAX_NESTING = 32                    # container levels of one structured parameter
_BODY_CAP = 1_000_000                # one captured body scanned for identifiers
_FIELDS_BODY_CAP = mass_assignment.MAX_BODY_CHARS
_URL_CAP = 8_192
_LABEL_CAP = 64                      # the matrix accepts labels of 1 to 64 characters
_METHOD_CAP = 16
_MAX_LABELS = 48                     # names in one list of identities

_OUTPUT_BUDGET = 1_400_000           # serialized characters of the lists of one result
_MAX_ROWS = 200
_MAX_MATRIX_LIST = 100               # candidates and coverage gaps returned by the matrix
_MAX_MARKDOWN_ROWS = 500
_MAX_ITEMS = id_patterns.MAX_ITEMS
_MAX_FIELD_ROWS = 500
_MAX_RESOURCES = 100
_MAX_RESOURCE_FIELDS = 500
_MAX_PROPERTY_CANDIDATES = 200
_MAX_MARKDOWN_RESOURCES = mass_assignment.MAX_TABLE_RESOURCES
_MAX_TABLE_ROWS = 200
_MAX_FLAT_FIELDS = mass_assignment.MAX_FIELDS_PER_RESOURCE

_MASK_FROM = 16                      # opaque identifier displays this long are masked here
_OPAQUE_KINDS = frozenset({"random-string", "hex-string", "hex-digest", "base64-data",
                           "hashid-like", "unknown"})
_SECRET_KINDS = frozenset({"jwt-shaped", "credential-like"})
_LABEL_KEYS = ("identity", "owner", "role")
_SCHEME_WORDS = ("bearer ", "basic ", "token ", "digest ")
# One unbroken run of letters and digits; a label written by a person has separators.
_ALNUM_RUN = re.compile(r"[A-Za-z0-9]{16,}")
# Lists of a resource review that hold one entry per field path.
_PATH_LISTS = ("request_fields", "response_fields", "response_only", "request_only", "echoed",
               "not_reflected", "value_differs", "create_only", "update_only")

_MATRIX_NOTE = ("Built offline from the supplied captures; no request was built or sent. Rows "
                "and candidates rank what a person reads first and are review candidates, not "
                "findings. Body text and header values are never returned; values in a URL path "
                "or under a query name that does not read as a credential name are shown as "
                "captured.")
_KEY_NOTE = ("Computed offline from the supplied method and URL; nothing was sent. The key only "
             "groups captures of the same request and is a review aid, not a finding.")
_ID_NOTE = ("Described offline from the supplied data; no identifier was generated and no request "
            "was built or sent. Labels describe formats and mark review candidates; they say "
            "nothing about the access control of the target. Opaque values of 16 characters or "
            "more are masked.")
_PROPERTY_NOTE = ("Compared offline from the supplied exchanges; no request was built or sent and "
                  "no value to send is proposed. Rows are review candidates derived from field "
                  "names and from what the capture holds, not findings. Field values are never "
                  "returned.")
_FIELDS_NOTE = ("Read offline from the supplied JSON text; nothing was sent and values are not "
                "returned. Classes come from field names only and mark review candidates, not "
                "findings.")


# --------------------------------------------------------------------------- parameters

def _int_in(params: Mapping[str, Any], name: str, low: int, high: int) -> int:
    value = params.get(name)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ToolkitError(f"parameter {name!r} must be between {low} and {high}")
    return value


def _check_size(value: Any, name: str, cap: int) -> None:
    """Refuse a structured value that is too large or too deeply nested (iterative walk)."""
    total = 0
    stack: List[Tuple[Any, int]] = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, str):
            total += len(item)
        elif isinstance(item, Mapping):
            if depth >= _MAX_NESTING:
                raise ToolkitError(f"parameter {name!r} is nested too deeply", "too_large")
            for key, child in item.items():
                total += len(str(key))
                stack.append((child, depth + 1))
        elif isinstance(item, (list, tuple)):
            if depth >= _MAX_NESTING:
                raise ToolkitError(f"parameter {name!r} is nested too deeply", "too_large")
            total += 2 * len(item)
            stack.extend((child, depth + 1) for child in item)
        else:
            total += 8
        if total > cap:
            raise ToolkitError(f"parameter {name!r} is too large (limit {cap} characters)",
                               "too_large")


def _array(params: Mapping[str, Any], name: str, cap: int = _JSON_CAP) -> list:
    """A non-empty JSON array within the size and nesting caps."""
    value = params.get(name)
    if not isinstance(value, list):
        raise ToolkitError(f"parameter {name!r} must be a JSON array")
    if not value:
        raise ToolkitError(f"parameter {name!r} holds no entries")
    _check_size(value, name, cap)
    return value


def _optional_text(params: Mapping[str, Any], name: str) -> Optional[str]:
    value = params.get(name)
    if not isinstance(value, str) or not value.strip():
        return None
    return value.strip()


def _now(ctx: OpContext) -> Optional[float]:
    """The injected clock as epoch seconds, or ``None``; an unusable clock is refused."""
    now = ctx.now
    if now is None:
        return None
    if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now) \
            or abs(now) > 1e11:
        raise ToolkitError("the context clock is not usable", "operation_failed")
    return float(now)


def _scope(ctx: OpContext) -> Any:
    """``ctx.scope`` as it is, or ``None``.  Never builds a scope from other data."""
    scope = ctx.scope
    if scope is None:
        return None
    if isinstance(scope, Mapping) or not callable(getattr(scope, "allows_url", None)):
        # The matrix would build a scope from a mapping; a context scope is only ever read.
        raise ToolkitError("the context scope is not usable", "operation_failed")
    return scope


def _call(func: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Run a wrapped function; its documented rejections become short ``invalid_input`` messages."""
    try:
        return func(*args, **kwargs)
    except ToolkitError:
        raise
    except ValueError as exc:
        raise ToolkitError(clip(str(exc), 240) or "the input was rejected") from None


def _credential_shaped(label: str) -> bool:
    text = label.strip()
    lowered = text.lower()
    if lowered.startswith(_SCHEME_WORDS) or (text.startswith("eyJ") and text.count(".") >= 2):
        return True
    for run in _ALNUM_RUN.findall(text[:256]):
        if any(c.isdigit() for c in run) and any(c.isalpha() for c in run):
            return True
    return False


def _check_label(value: Any, where: str) -> None:
    if isinstance(value, str) and _credential_shaped(value):
        raise ToolkitError(f"{where} is shaped like a credential; use a short label such as "
                           "owner or user-b")


def _labels(params: Mapping[str, Any], name: str) -> Optional[List[str]]:
    values = params.get(name)
    if values is None:
        return None
    if not isinstance(values, list) or len(values) > _MAX_LABELS:
        raise ToolkitError(f"parameter {name!r} must hold at most {_MAX_LABELS} names")
    for value in values:
        if not isinstance(value, str) or len(value) > _LABEL_CAP:
            raise ToolkitError(f"parameter {name!r}: each name is text of at most "
                               f"{_LABEL_CAP} characters")
        _check_label(value, f"parameter {name!r}")
    return list(values) or None


# --------------------------------------------------------------------------- bounded output

class _Budget:
    """Size budget shared by the lists of one result."""

    __slots__ = ("left",)

    def __init__(self, chars: int = _OUTPUT_BUDGET) -> None:
        self.left = chars

    def take(self, items: Any, limit: int) -> List[Any]:
        """The first entries of ``items`` that fit ``limit`` and what is left of the budget."""
        kept: List[Any] = []
        for item in items:
            if len(kept) >= limit:
                break
            cost = len(json.dumps(item, ensure_ascii=False, default=str))
            if cost > self.left and kept:
                break
            self.left -= cost
            kept.append(item)
            if self.left <= 0:
                break
        return kept


def _cut(payload: Dict[str, Any], key: str, limit: int, budget: _Budget) -> None:
    """Cut ``payload[key]`` to ``limit`` entries and the budget; record the totals next to it."""
    items = list(payload.get(key) or [])
    kept = budget.take(items, limit)
    payload[key] = kept
    payload[f"{key}_total"] = len(items)
    payload[f"{key}_omitted"] = len(items) - len(kept)


def _signal_dicts(signals: Any) -> List[Dict[str, Any]]:
    return [signal.to_dict() for signal in signals]


# --------------------------------------------------------------------------- authz_matrix

def _matrix(params: Mapping[str, Any], ctx: OpContext) -> Any:
    observations = _array(params, "observations")
    for index, item in enumerate(observations[:authz_matrix.MAX_OBSERVATIONS]):
        if isinstance(item, Mapping):
            for key in _LABEL_KEYS:
                _check_label(item.get(key), f"observation {index}: {key}")
    baseline = _optional_text(params, "baseline")
    _check_label(baseline, "parameter 'baseline'")
    threshold = params.get("similar_threshold")
    return _call(
        authz_matrix.build_matrix, observations,
        baseline=baseline,
        scope=_scope(ctx),
        identities=_labels(params, "identities"),
        anonymous=_labels(params, "anonymous"),
        include_excerpts=False,
        similar_threshold=0.9 if threshold is None else threshold,
    )


def _run_authz_matrix_build(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    max_rows = _int_in(params, "max_rows", 1, _MAX_ROWS)
    payload = _matrix(params, ctx).to_dict()
    budget = _Budget()
    # Candidates first: they are what is read first, so a size budget cuts rows before them.
    _cut(payload, "candidates", _MAX_MATRIX_LIST, budget)
    _cut(payload, "gaps", _MAX_MATRIX_LIST, budget)
    _cut(payload, "rows", max_rows, budget)
    payload["scope_applied"] = ctx.scope is not None
    payload["sent"] = False
    payload["note"] = _MATRIX_NOTE
    return payload


def _run_authz_matrix_markdown(params: Dict[str, Any], ctx: OpContext) -> str:
    max_rows = _int_in(params, "max_rows", 1, _MAX_MARKDOWN_ROWS)
    return _call(authz_matrix.render_markdown, _matrix(params, ctx), max_rows=max_rows)


def _run_authz_matrix_signals(params: Dict[str, Any], ctx: OpContext) -> List[Dict[str, Any]]:
    max_signals = _int_in(params, "max_signals", 1, authz_matrix.MAX_SIGNALS)
    return _signal_dicts(_call(authz_matrix.to_signals, _matrix(params, ctx),
                               max_signals=max_signals))


def _run_authz_matrix_key(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    url = _optional_text(params, "url")
    if url is None:
        raise ToolkitError("parameter 'url' is empty")
    method = _optional_text(params, "method") or "GET"
    key = _call(authz_matrix.normalise_request_key, method, url)
    scope = _scope(ctx)
    return {
        "key": key,
        "method": key.split(" ", 1)[0],
        # A label only: the URL is compared with the workspace scope, which is not changed.
        "in_scope": None if scope is None else bool(in_scope(url, scope)),
        "scope_applied": scope is not None,
        "sent": False,
        "note": _KEY_NOTE,
    }


# --------------------------------------------------------------------------- id_patterns

def _tighten(entry: Dict[str, Any]) -> Dict[str, Any]:
    """Mask the display of an opaque value that the module shows because it is under 32 characters."""
    display = entry.get("display")
    kind = entry.get("kind")
    if not isinstance(display, str) or entry.get("masked"):
        return entry
    if kind in _SECRET_KINDS or (kind in _OPAQUE_KINDS and len(display) >= _MASK_FROM):
        entry["display"] = redact(display, 4)
        entry["masked"] = True
    return entry


def _mask_runs(text: Any) -> Any:
    """``text`` with every long run of mixed letters and digits replaced by ``{key}``."""
    if not isinstance(text, str):
        return text
    return _ALNUM_RUN.sub(
        lambda match: "{key}" if _credential_shaped(match.group(0)) else match.group(0), text)


def _run_id_patterns_classify(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    value = params.get("value")
    if not isinstance(value, str) or not value.strip():
        raise ToolkitError("parameter 'value' is empty")
    payload = _tighten(_call(id_patterns.classify_identifier, value, now=_now(ctx)).to_dict())
    payload["sent"] = False
    payload["note"] = _ID_NOTE
    return payload


def _run_id_patterns_extract(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    max_items = _int_in(params, "max_items", 1, _MAX_ITEMS)
    url = _optional_text(params, "url")
    body = _optional_text(params, "body")
    headers = params.get("headers") or None
    if url is None and body is None and headers is None:
        raise ToolkitError("give at least one of the parameters 'url', 'body' and 'headers'")
    result = _call(id_patterns.extract_identifiers, url, body, headers, now=_now(ctx),
                   max_items=max_items)
    payload = result.to_dict()
    before = sum(1 for item in payload["items"] if item.get("masked"))
    payload["items"] = [_tighten(item) for item in payload["items"]]
    for item in payload["items"]:
        item["key"] = _mask_runs(item.get("key"))
    payload["masked_count"] += sum(1 for item in payload["items"] if item.get("masked")) - before
    _cut(payload, "items", max_items, _Budget())
    payload["truncated"] = bool(payload["truncated"] or payload["items_omitted"])
    payload["sent"] = False
    payload["note"] = _ID_NOTE
    return payload


def _run_id_patterns_samples(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    values = _array(params, "values", _SAMPLES_CAP)
    payload = _call(id_patterns.analyze_samples, values, now=_now(ctx)).to_dict()
    payload["sent"] = False
    payload["note"] = _ID_NOTE
    return payload


def _run_id_patterns_summary(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    max_fields = _int_in(params, "max_fields", 1, _MAX_FIELD_ROWS)
    max_signals = _int_in(params, "max_signals", 0, id_patterns.MAX_SIGNALS)
    now = _now(ctx)
    summary = _call(id_patterns.summarize, _array(params, "observations"), now=now)
    payload = summary.to_dict()
    budget = _Budget()
    signals = _signal_dicts(_call(id_patterns.to_signals, summary, now=now,
                                  max_signals=max_signals)) if max_signals else []
    # A key path can carry a key name taken from the data; a token-shaped one is not repeated.
    for row in payload["fields"]:
        row["key"] = _mask_runs(row.get("key"))
    for signal in signals:
        signal["evidence"] = _mask_runs(signal.get("evidence"))
        if isinstance(signal.get("detail"), dict) and "key" in signal["detail"]:
            signal["detail"]["key"] = _mask_runs(signal["detail"]["key"])
    payload["review_candidates"] = sum(1 for row in payload["fields"] if row["review_candidate"])
    payload["signals"] = budget.take(signals, max_signals)
    _cut(payload, "fields", max_fields, budget)
    payload["sent"] = False
    payload["note"] = _ID_NOTE
    return payload


# --------------------------------------------------------------------------- mass_assignment

def _report(params: Mapping[str, Any]) -> Any:
    exchanges = _array(params, "exchanges")
    documented = params.get("documented_fields")
    if documented is not None:
        if not isinstance(documented, (list, Mapping)):
            raise ToolkitError("parameter 'documented_fields' must be a JSON array or object")
        _check_size(documented, "documented_fields", _DOC_CAP)
    return _call(mass_assignment.review_property_gaps, exchanges, documented or None,
                 include_samples=False)


def _resource_view(resource: Dict[str, Any], max_fields: int) -> Dict[str, Any]:
    """One resource without its repeated candidates and with its per-field lists cut."""
    view = dict(resource)
    view["candidate_count"] = len(view.pop("candidates", None) or [])
    fields = list(view.get("fields") or [])
    view["fields"] = fields[:max_fields]
    view["fields_total"] = len(fields)
    cut = len(fields) > max_fields
    for key in _PATH_LISTS:
        paths = list(view.get(key) or [])
        cut = cut or len(paths) > max_fields
        view[key] = paths[:max_fields]
    view["lists_cut"] = cut
    return view


def _run_mass_assignment_review(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    max_resources = _int_in(params, "max_resources", 1, _MAX_RESOURCES)
    max_fields = _int_in(params, "max_fields", 1, _MAX_RESOURCE_FIELDS)
    payload = _report(params).to_dict()
    budget = _Budget()
    _cut(payload, "candidates", _MAX_PROPERTY_CANDIDATES, budget)
    payload["resources"] = [_resource_view(item, max_fields) for item in payload["resources"]]
    _cut(payload, "resources", max_resources, budget)
    payload["sent"] = False
    payload["note"] = _PROPERTY_NOTE
    return payload


def _run_mass_assignment_signals(params: Dict[str, Any], ctx: OpContext) -> List[Dict[str, Any]]:
    max_signals = _int_in(params, "max_signals", 1, mass_assignment.MAX_SIGNALS)
    return _signal_dicts(_call(mass_assignment.to_signals, _report(params),
                               max_signals=max_signals))


def _run_mass_assignment_markdown(params: Dict[str, Any], ctx: OpContext) -> str:
    max_resources = _int_in(params, "max_resources", 1, _MAX_MARKDOWN_RESOURCES)
    max_rows = _int_in(params, "max_rows", 1, _MAX_TABLE_ROWS)
    return _call(mass_assignment.to_markdown, _report(params), max_resources=max_resources,
                 max_rows=max_rows)


def _run_mass_assignment_fields(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    max_fields = _int_in(params, "max_fields", 1, _MAX_FLAT_FIELDS)
    body = params.get("body")
    if not isinstance(body, str) or not body.strip():
        raise ToolkitError("parameter 'body' is empty")
    flat = _call(mass_assignment.flatten_fields, body, max_fields=_MAX_FLAT_FIELDS)
    rows: List[Dict[str, Any]] = []
    classes: Dict[str, int] = {}
    for path, types in flat.items():
        found = _call(mass_assignment.classify_field, path).to_dict()
        classes[found["review_class"]] = classes.get(found["review_class"], 0) + 1
        rows.append({"path": path, "types": list(types), "review_class": found["review_class"],
                     "label": found["label"], "reason": found["reason"],
                     "sensitive_name": found["sensitive_name"]})
    order = {name: rank for rank, name in enumerate(mass_assignment.REVIEW_CLASSES)}
    rows.sort(key=lambda row: (order.get(row["review_class"], len(order)), row["path"]))
    payload: Dict[str, Any] = {
        "measured": "field paths, JSON types and name-based review class of one JSON body",
        "fields": rows,
        "classes": {name: classes[name] for name in mass_assignment.REVIEW_CLASSES
                    if name in classes},
    }
    _cut(payload, "fields", max_fields, _Budget())
    payload["truncated"] = bool(payload["fields_omitted"]) or len(flat) >= _MAX_FLAT_FIELDS
    payload["sent"] = False
    payload["note"] = _FIELDS_NOTE
    return payload


# --------------------------------------------------------------------------- examples

_EX_INVOICE = '{"id": 1001, "customer": "alice", "email": "alice@example.com", "total": 42}'
_EX_JSON = {"Content-Type": "application/json"}
_EX_OBSERVATIONS: List[Dict[str, Any]] = [
    {"identity": "owner", "role": "owner", "owner": "owner", "method": "GET",
     "url": "https://api.example.com/v1/invoices/1001", "status": 200, "body": _EX_INVOICE,
     "headers": _EX_JSON},
    {"identity": "user-b", "role": "user", "owner": "owner", "method": "GET",
     "url": "https://api.example.com/v1/invoices/1001", "status": 200, "body": _EX_INVOICE,
     "headers": _EX_JSON},
    {"identity": "anonymous", "owner": "owner", "method": "GET",
     "url": "https://api.example.com/v1/invoices/1001", "status": 401,
     "body": '{"error": "sign in first"}', "headers": _EX_JSON},
    {"identity": "owner", "role": "owner", "method": "GET",
     "url": "https://api.example.com/v1/profile", "status": 200, "body": '{"name": "alice"}',
     "headers": _EX_JSON},
]
_EX_MATRIX: Dict[str, Any] = {"observations": _EX_OBSERVATIONS, "baseline": "owner",
                              "identities": ["owner", "user-b", "anonymous"]}
_EX_ID_OBSERVATIONS: List[Dict[str, Any]] = [
    {"method": "GET", "url": f"https://api.example.com/v1/orders/{number}", "status": 200,
     "response_body": json.dumps({"id": number, "total": 5})}
    for number in (1001, 1002, 1003)
]
_EX_EXCHANGES: List[Dict[str, Any]] = [
    {"method": "POST", "url": "https://api.example.com/v1/users",
     "request_content_type": "application/json",
     "request_body": '{"name": "alice", "email": "alice@example.com"}', "status": 201,
     "response_body": '{"id": 7, "name": "alice", "email": "alice@example.com", '
                      '"role": "member", "is_admin": false}',
     "identity": "account-a"},
    {"method": "PATCH", "url": "https://api.example.com/v1/users/7",
     "request_content_type": "application/json",
     "request_body": '{"name": "alice b", "plan": "pro"}', "status": 200,
     "response_body": '{"id": 7, "name": "alice b", "email": "alice@example.com", '
                      '"role": "member", "is_admin": false, "plan": "pro"}',
     "identity": "account-a"},
]
_EX_DOCUMENTED: List[Dict[str, Any]] = [{"path": "role", "access": "read-only"}]
_EX_REVIEW: Dict[str, Any] = {"exchanges": _EX_EXCHANGES, "documented_fields": _EX_DOCUMENTED}


# --------------------------------------------------------------------------- registry entries

def _op(name: str, title: str, summary: str,
        run: Callable[[Dict[str, Any], OpContext], Any], params: Tuple[Param, ...],
        tags: Tuple[str, ...], example: Mapping[str, Any], returns: str = "json") -> Operation:
    return Operation(id=f"{_GROUP}.{name}", title=title, summary=summary, run=run, params=params,
                     returns=returns, tags=tags, example=example)


def operations() -> List[Operation]:
    """The operations of this module, in a stable order."""
    observations = Param(
        "observations", "json", required=True, max_chars=_JSON_CAP,
        description="JSON array of captured responses: objects with identity, method, url, status, body and optional headers, owner, role.")
    baseline = Param("baseline", "string", max_chars=_LABEL_CAP,
                     description="Label of the owner or most privileged test identity; chosen from the data when empty.")
    identities = Param("identities", "list",
                       description="Labels of the test identities meant to be compared, so one without captures shows as a gap.")
    anonymous = Param("anonymous", "list",
                      description="Labels of identities that were captured without signing in.")
    threshold = Param("similar_threshold", "number", default=0.9,
                      description="Similarity from which two bodies are labelled similar (0.5 to 1.0).")
    matrix = (observations, baseline, identities, anonymous, threshold)
    id_observations = Param(
        "observations", "json", required=True, max_chars=_JSON_CAP,
        description="JSON array of captured exchanges: objects with url and optional method, headers, body, status, response_body.")
    exchanges = Param(
        "exchanges", "json", required=True, max_chars=_JSON_CAP,
        description="JSON array of captured exchanges: objects with method, url, request_body, request_content_type, status, response_body and optional identity.")
    documented = Param(
        "documented_fields", "json", max_chars=_DOC_CAP,
        description="Optional field list from documentation: an array of {path, access, resource} objects with access read-only or writable.")
    review = (exchanges, documented)
    return [
        _op("authz_matrix_build", "Access-control matrix",
            "Lines up captured responses per request key and test identity offline with status, "
            "size, digest and similarity to the reference identity; it builds no requests and "
            "returns review candidates and coverage gaps for a person to read.",
            _run_authz_matrix_build,
            matrix + (Param("max_rows", "integer", default=50,
                            description=f"Maximum matrix rows returned (1 to {_MAX_ROWS})."),),
            ("authz", "matrix", "identities", "review"), _EX_MATRIX),
        _op("authz_matrix_markdown", "Access-control matrix (Markdown)",
            "Renders the access-control matrix of captured responses offline as a Markdown table "
            "with status, label and similarity per identity; it builds no requests and the table "
            "lists review candidates, never body or header content.",
            _run_authz_matrix_markdown,
            matrix + (Param("max_rows", "integer", default=50,
                            description=f"Maximum table rows (1 to {_MAX_MARKDOWN_ROWS})."),),
            ("authz", "matrix", "markdown", "report"), _EX_MATRIX, returns="text"),
        _op("authz_matrix_signals", "Access-control matrix signals",
            "Turns the access-control matrix of captured responses offline into sorted signals, "
            "one per cell worth reading plus a coverage summary; it builds no requests and "
            "returns review candidates whose severity is a reading priority.",
            _run_authz_matrix_signals,
            matrix + (Param("max_signals", "integer", default=50,
                            description=f"Maximum signals returned (1 to {authz_matrix.MAX_SIGNALS})."),),
            ("authz", "matrix", "signals", "review"), _EX_MATRIX, returns="signals"),
        _op("authz_matrix_key", "Request key",
            "Computes offline the row key the access-control matrix uses for one captured request "
            "(method and canonical URL without cache busters, credential-like query values "
            "masked); it builds no requests and the key only groups review candidates.",
            _run_authz_matrix_key,
            (Param("url", "string", required=True, max_chars=_URL_CAP,
                   description="Absolute http or https URL of a captured request; never fetched."),
             Param("method", "string", default="GET", max_chars=_METHOD_CAP,
                   description="HTTP method of the captured request.")),
            ("authz", "matrix", "url", "key"),
            {"method": "get",
             "url": "https://api.example.com/v1/invoices/1001?b=2&a=1&_=1700000000"}),
        _op("id_patterns_classify", "Classify identifier",
            "Describes offline what kind of identifier one supplied value is and what its format "
            "encodes (counter, timestamp, random part); it builds no requests, generates no "
            "identifiers and returns review candidates as a format label only.",
            _run_id_patterns_classify,
            (Param("value", "string", required=True, max_chars=id_patterns.MAX_VALUE_CHARS,
                   description="One identifier as it was observed, for example a UUID or an order number."),),
            ("identifiers", "idor", "format", "classify"),
            {"value": "018f3b2e-7c1a-7d3f-9a4b-1234567890ab"}),
        _op("id_patterns_extract", "Extract identifiers",
            "Lists offline the identifier-looking values of one captured URL, JSON body and "
            "header set with their kind and format label, credential-looking values masked; it "
            "builds no requests and returns review candidates.",
            _run_id_patterns_extract,
            (Param("url", "string", max_chars=_URL_CAP,
                   description="URL of the captured request; never fetched."),
             Param("body", "text", max_chars=_BODY_CAP,
                   description="Captured JSON body as text; other bodies are not scanned."),
             Param("headers", "headers", description="Captured headers."),
             Param("max_items", "integer", default=100,
                   description=f"Maximum identifiers returned (1 to {_MAX_ITEMS}).")),
            ("identifiers", "idor", "extract", "url"),
            {"url": "https://api.example.com/v1/users/1001/orders/550e8400-e29b-41d4-a716-446655440000?account_id=77",
             "body": '{"ownerId": 1002, "note": "second order"}',
             "headers": {"X-Request-Id": "req-7"}}),
        _op("id_patterns_samples", "Compare identifier samples",
            "Compares offline several observed values of one field: kinds, ordering, gaps between "
            "integers and embedded timestamps; it builds no requests, generates no identifiers "
            "and returns review candidates as a format label only.",
            _run_id_patterns_samples,
            (Param("values", "json", required=True, max_chars=_SAMPLES_CAP,
                   description="JSON array of observed values of one field (strings or integers), in the order they were seen."),),
            ("identifiers", "idor", "samples", "format"),
            {"values": [1001, 1002, 1003, 1005]}),
        _op("id_patterns_summary", "Identifier formats per endpoint",
            "Summarises offline which identifier formats captured exchanges use per endpoint "
            "path template and field, with signals for the rows to read first; it builds no "
            "requests and returns review candidates.",
            _run_id_patterns_summary,
            (id_observations,
             Param("max_fields", "integer", default=100,
                   description=f"Maximum summary rows returned (1 to {_MAX_FIELD_ROWS})."),
             Param("max_signals", "integer", default=20,
                   description=f"Maximum signals returned (0 to {id_patterns.MAX_SIGNALS}).")),
            ("identifiers", "idor", "endpoints", "summary"),
            {"observations": _EX_ID_OBSERVATIONS}),
        _op("mass_assignment_review", "Object property gap review",
            "Compares offline, per resource, the properties clients sent in captured write "
            "requests with the properties captured responses returned; it builds no requests, "
            "proposes no values and returns review candidates without field values.",
            _run_mass_assignment_review,
            review + (Param("max_resources", "integer", default=20,
                            description=f"Maximum resources returned (1 to {_MAX_RESOURCES})."),
                      Param("max_fields", "integer", default=100,
                            description=f"Maximum fields returned per resource (1 to {_MAX_RESOURCE_FIELDS}).")),
            ("properties", "bopla", "fields", "review"), _EX_REVIEW),
        _op("mass_assignment_signals", "Object property gap signals",
            "Turns the object property gap review of captured exchanges offline into sorted "
            "signals, one per property worth reading; it builds no requests and returns review "
            "candidates whose severity is a reading priority.",
            _run_mass_assignment_signals,
            review + (Param("max_signals", "integer", default=50,
                            description=f"Maximum signals returned (1 to {mass_assignment.MAX_SIGNALS})."),),
            ("properties", "bopla", "signals", "review"), _EX_REVIEW, returns="signals"),
        _op("mass_assignment_markdown", "Object property gap review (Markdown)",
            "Renders the object property gap review of captured exchanges offline as Markdown: "
            "one field table per resource and the top review candidates; it builds no requests "
            "and shows no field values.",
            _run_mass_assignment_markdown,
            review + (Param("max_resources", "integer", default=20,
                            description=f"Maximum resource tables (1 to {_MAX_MARKDOWN_RESOURCES})."),
                      Param("max_rows", "integer", default=mass_assignment.MAX_TABLE_ROWS,
                            description=f"Maximum field rows per table (1 to {_MAX_TABLE_ROWS}).")),
            ("properties", "bopla", "markdown", "report"), _EX_REVIEW, returns="text"),
        _op("mass_assignment_fields", "Field paths and review classes",
            "Lists offline the field paths of one captured JSON body with their JSON types and a "
            "name-based review class (privilege, ownership, state, money and others); it builds "
            "no requests and returns review candidates without values.",
            _run_mass_assignment_fields,
            (Param("body", "text", required=True, max_chars=_FIELDS_BODY_CAP,
                   description="One captured JSON body as text."),
             Param("max_fields", "integer", default=200,
                   description=f"Maximum field paths returned (1 to {_MAX_FLAT_FIELDS}).")),
            ("properties", "bopla", "fields", "classify"),
            {"body": '{"user": {"id": 7, "role": "member", "is_admin": false, '
                     '"owner_id": 3, "email": "alice@example.com"}, "items": [{"price": 5}]}'}),
    ]
