"""Toolkit operations for the later importers and the evidence pack.

Group ``importers``: saved scanner reports (``raven.importers.scanner_reports``),
Protocol Buffers / gRPC definitions and wire data (``raven.importers.proto``)
and WSDL / WADL service descriptions (``raven.importers.wsdl``).
Group ``reportkit``: the redacted evidence bundle
(``raven.reportkit.evidence_pack``).

Contract of every operation in this module:

* It only PARSES, MASKS and CAPS what the operator supplied.  Nothing is sent,
  nothing is stored, no file is opened and the workspace scope is never
  changed.  Parameters are data, never paths; a file name is a label.
* ``ctx.scope`` is passed to every importer that accepts a scope, so entries
  outside it are reported as skipped exactly as the importer already does, and
  it is the only source of the scope labels in a result.  It is read only.
* Request drafts are returned in display form: the importer's own
  ``to_dict(redact=True)``, then credential-bearing and secret-named header
  values are replaced, and URLs, bodies and every other returned string go
  through ``raven.reportkit.export.redact_text`` (credential headers, bearer
  tokens, JWT-shaped strings, vendor-prefixed keys, ``name=value`` pairs with a
  sensitive name, URL userinfo).  Secret-named XML elements and attributes in
  bodies are masked as well; ``?type?`` placeholders are kept.
* Decoded protobuf payloads are returned verbatim by the importer, so the
  wrapper masks them: values under secret-looking field names, credential
  shapes inside strings, strings that are one long opaque token and ``bytes``
  values above 18 bytes.  Raw frame payloads are never returned.
* Masking is best effort.  A secret under an innocent name, in a URL path or
  inside free text without a known shape is not detected, and a harmless value
  under a secret-looking name is hidden.
* Output is bounded: lists are paged or capped, long strings and bodies are
  cut, one result has a total size budget, and every cut is counted in
  ``output_cuts``.
* The evidence pack is built in memory from the supplied items.  Text items
  are always redacted, the collection statement is never confirmed here, and
  the zip archive is returned (as base64 text) only on request and only below
  a size cap.  Nothing is written to disk and nothing is submitted.
* Candidates, checks and signals are review priorities for a human, never a
  verdict.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from raven.analyzers.base import clip, redact
from raven.importers import proto, scanner_reports, wsdl
from raven.importers.base import MAX_ITEMS, SENSITIVE_HEADERS, ImportResult, in_scope
from raven.reportkit import evidence_pack
from raven.reportkit.export import redact_text

from . import MAX_INPUT_CHARS, OpContext, Operation, Param, ToolkitError, to_jsonable

__all__ = ["operations"]

_IMPORTERS = "importers"
_REPORTKIT = "reportkit"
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
_ISSUE_CHARS = 4_000                 # characters kept per text field of a scanner candidate
_KEY_CHARS = 200
_MAX_DEPTH = 12
_OUTPUT_BUDGET = 1_200_000           # serialized characters of one result, below the registry cap
_MASK_MARGIN = 256                   # extra characters scanned past a cut, so a split value is seen
_MAX_MARKUP_CHARS = 1_000_000        # bodies above this size are not scanned for markup secrets

_MAX_PROTO_FILES = 200
_MAX_SCHEMA_CHARS = 1_000_000
_MAX_WIRE_BYTES = 1_000_000          # decoded size of one message or gRPC body
_WIRE_TEXT_CAP = 2_100_000           # hex text of _MAX_WIRE_BYTES, with room for whitespace
_DEFAULT_DECODE_DEPTH = 8
_MAX_DECODE_DEPTH = 10               # keeps the nested result inside the registry's depth guard
_DECODE_TREE_DEPTH = 3 * _MAX_DECODE_DEPTH + 6
_DECODE_ITEMS = 500                  # entries kept per list or mapping of a decoded message
_DECODE_CHARS = 2_000                # characters kept per decoded string
_OPAQUE_MIN = 24                     # shortest string treated as one opaque token
_BYTES_KEEP = 24                     # base64 characters (18 bytes) of a bytes value shown unmasked
_DEFAULT_FRAMES = 20
_MAX_FRAMES = 200

_MAX_ARCHIVE_BYTES = 1_000_000       # largest built archive returned as base64 text
_ARCHIVE_RESULT_BUDGET = 500_000     # budget of the rest of the result when the archive is returned
_MAX_VERIFY_BYTES = 2_000_000        # largest archive accepted for verification
_VERIFY_TEXT_CAP = 2_800_000
_MAX_INDEX_CHARS = 200_000
_MAX_CHECKS = 300
_MAX_ATTESTATION_CHARS = 2_000
_ITEM_FIELD_CHARS = {"name": 300, "media_type": 120, "captured_at": 64, "description": 2_000,
                     "source": 300}
_ITEM_KEYS = frozenset(_ITEM_FIELD_CHARS) | {"kind", "text", "content_base64", "request",
                                             "response", "combined"}

_REDACTED = "[redacted]"
_WITHHELD = "[withheld]"
_TOO_DEEP = "…[nested too deeply]"
_BUDGET_MARK = "…[output budget reached]"
_URL_KEYS = frozenset({"url", "uri", "endpoint", "address", "base_url", "source_url", "location_url"})

# Secret-looking header, field, element and attribute names (a name heuristic).
_SECRET_NAME = re.compile(
    r"pass(?:word|wd|phrase|code)?|pwd|secret|token|api[_-]?key|credential|session|signature|"
    r"cookie|otp|auth",
    re.IGNORECASE)
_MARKUP_ELEMENT = re.compile(
    r"<((?:[A-Za-z_][\w.-]{0,40}:)?[A-Za-z_][\w.-]{0,80})((?:\s[^<>]{0,300})?)>"
    r"([^<>]{1,4096})</\1\s{0,8}>")
_MARKUP_ATTRIBUTE = re.compile(
    r"(?<![\w.:-])([A-Za-z_][\w.:-]{0,80})(\s{0,4}=\s{0,4})(\"[^\"<>]{1,2048}\"|'[^'<>]{1,2048}')")
_PLACEHOLDER = re.compile(r"\?[A-Za-z][\w:.-]{0,40}\?|REDACTED|\[redacted\]", re.IGNORECASE)

_HEX_TEXT = re.compile(r"[0-9a-fA-F]*")
_BASE64_TEXT = re.compile(r"[A-Za-z0-9+/_-]*={0,2}")
_BASE64_STREAM = re.compile(r"[A-Za-z0-9+/=]*")
_OPAQUE_TEXT = re.compile(r"[A-Za-z0-9_+/=-]*")
_UUID_TEXT = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
_PATH_TEXT = re.compile(r"/?[a-z0-9_-]{1,200}(?:/[a-z0-9_-]{1,200}){1,64}/?")

_NOTE = ("Parsed offline from the supplied text. Nothing was sent, nothing was stored and the "
         "workspace scope was not changed.")
_MASK_NOTE = ("Masking is best effort: a secret under an innocent name or without a known shape "
              "is not detected.")
_DECODE_NOTE = ("Decoded offline from the supplied text; nothing was sent or stored. "
                "Credential-shaped values are masked on a best-effort basis: secret-looking field "
                "names, credential shapes inside strings, strings that are one long opaque token "
                "and bytes values above 18 bytes. A secret under an innocent name or inside free "
                "text is not detected, so read the result before sharing it.")
_PACK_NOTE = ("Built in memory from the supplied items. Nothing was written to disk and nothing "
              "was submitted. Text items are always redacted here; redaction is pattern based, so "
              "read every file before sending. Binary items are stored unchanged and need a manual "
              "review. The collection statement is never confirmed by this operation.")
_CHECK_NOTE = "Checks are review priorities for the researcher, not a verdict."


# --------------------------------------------------------------------------- bounding

class _Cuts:
    """Size budget of one result, with counts of what was cut and what was masked."""

    __slots__ = ("items", "strings", "masked", "left")

    def __init__(self, budget: int = _OUTPUT_BUDGET) -> None:
        self.items = 0
        self.strings = 0
        self.masked = 0
        self.left = budget

    def spend(self, text: str) -> None:
        self.left -= len(json.dumps(text, ensure_ascii=False))

    def fit(self, text: str) -> str:
        """``text`` cut to what is left of the budget; the cost is charged."""
        if self.left <= 0:
            self.strings += 1
            return _BUDGET_MARK
        cost = len(json.dumps(text, ensure_ascii=False))
        if cost > self.left:
            # One character serialises to at most six, so this cannot overshoot.
            self.strings += 1
            text = text[:max(0, self.left // 6)] + _BUDGET_MARK
            cost = len(json.dumps(text, ensure_ascii=False))
        self.left -= cost
        return text

    def text(self, value: str, chars: int, *, url: bool = False) -> str:
        """Masked, cut and budgeted copy of one string."""
        window = value[:chars * 2 + _MASK_MARGIN]
        try:
            masked, count = redact_text(window, url=url)
        except Exception:            # never return a value the redactor could not read
            self.masked += 1
            return self.fit(_WITHHELD)
        if count:
            self.masked += count
            window = masked
        if len(value) > chars:
            self.strings += 1
            window = window[:chars] + f"…[+{len(value) - chars} chars]"
        return self.fit(window)

    def to_dict(self) -> Dict[str, int]:
        return {"items": self.items, "strings": self.strings}


def _number(value: Any, cuts: _Cuts) -> Any:
    if isinstance(value, bool) or value is None:
        cuts.left -= 6
    elif isinstance(value, int):
        cuts.left -= value.bit_length() // 3 + 3
    else:
        cuts.left -= 26
    return value


def _shrink(value: Any, cuts: _Cuts, *, items: int = _LIST_ITEMS, chars: int = _STRING_CHARS,
            depth: int = 0, url: bool = False) -> Any:
    """Bounded, masked copy of JSON-safe data: strings, lists and mappings are cut and counted."""
    if isinstance(value, str):
        return cuts.text(value, chars, url=url)
    if value is None or isinstance(value, (bool, int, float)):
        return _number(value, cuts)
    if depth >= _MAX_DEPTH:
        cuts.items += 1
        return _TOO_DEEP
    if isinstance(value, Mapping):
        out: Dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= items or cuts.left <= 0:
                cuts.items += len(value) - index
                break
            name = str(key)[:_KEY_CHARS]
            cuts.spend(name)
            out[name] = _shrink(item, cuts, items=items, chars=chars, depth=depth + 1,
                                url=name.lower() in _URL_KEYS)
        return out
    if isinstance(value, (list, tuple)):
        kept: List[Any] = []
        for index, item in enumerate(value):
            if index >= items or cuts.left <= 0:
                cuts.items += len(value) - index
                break
            cuts.left -= 2
            kept.append(_shrink(item, cuts, items=items, chars=chars, depth=depth + 1, url=url))
        return kept
    return cuts.text(str(value)[:chars], chars)


def _bounded(value: Any, cuts: _Cuts, **limits: int) -> Any:
    return _shrink(to_jsonable(value), cuts, **limits)


def _capped(values: Any, limit: int, cuts: _Cuts, *, chars: int = _STRING_CHARS) -> Tuple[list, int]:
    """The first ``limit`` entries of a list in bounded form, and how many were left out."""
    values = list(values) if isinstance(values, (list, tuple)) else []
    kept = [_bounded(item, cuts, chars=chars) for item in values[:limit]]
    return kept, max(0, len(values) - limit)


def _page(entries: List[Any], cuts: _Cuts, render: Callable[[Any], Any]) -> List[Any]:
    """Render entries until the size budget is used up; entries left out are counted."""
    out: List[Any] = []
    for index, entry in enumerate(entries):
        if cuts.left <= 0:
            cuts.items += len(entries) - index
            break
        shown = render(entry)
        if cuts.left <= 0 and index:
            # The budget ran out inside this entry: leave it out instead of returning half of it.
            cuts.items += len(entries) - index
            break
        out.append(shown)
    return out


def _page_info(offset: int, limit: int, returned: int, total: int) -> Dict[str, int]:
    return {"offset": offset, "limit": limit, "returned": returned, "total": total,
            "omitted": max(0, total - returned)}


def _finish(payload: Dict[str, Any], cuts: _Cuts, note: str) -> Dict[str, Any]:
    payload["masked_values"] = cuts.masked
    payload["output_cuts"] = cuts.to_dict()
    payload["note"] = note
    return payload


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


def _paging(params: Mapping[str, Any]) -> Tuple[int, int]:
    return _int_in(params, "offset", 0, _MAX_OFFSET), _int_in(params, "limit", 1, _MAX_LIMIT)


def _request_args(params: Mapping[str, Any]) -> Tuple[int, int, int]:
    """Validated ``(offset, limit, max_body_chars)``, checked before any parsing starts."""
    offset, limit = _paging(params)
    return offset, limit, _int_in(params, "max_body_chars", 0, _MAX_BODY_CHARS)


def _http_url(params: Mapping[str, Any], name: str) -> Optional[str]:
    value = _optional_text(params, name)
    if value is not None and not value.lower().startswith(("http://", "https://")):
        raise ToolkitError(f"parameter {name!r} must be an absolute http(s) URL")
    return value


def _call(func: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Run a wrapped function; its documented rejections become short ``invalid_input`` messages."""
    try:
        return func(*args, **kwargs)
    except ToolkitError:
        raise
    except ValueError as exc:            # ImportError_, EvidencePackError and their subclasses
        raise ToolkitError(clip(str(exc), 240) or "the input was rejected") from None


def _binary(text: str, encoding: str, cap: int, name: str) -> Tuple[bytes, str]:
    """Bytes of a base64 or hex text parameter, under ``cap``, and the encoding that was used."""
    compact = "".join(text.split())
    if not compact:
        raise ToolkitError(f"parameter {name!r} is empty")
    body = compact[2:] if compact[:2] in ("0x", "0X") else compact
    if encoding == "auto":
        encoding = "hex" if len(body) % 2 == 0 and _HEX_TEXT.fullmatch(body) else "base64"
    if encoding == "hex":
        if not body or len(body) % 2 or not _HEX_TEXT.fullmatch(body):
            raise ToolkitError(f"parameter {name!r} is not valid hex text")
        if len(body) // 2 > cap:
            raise ToolkitError(f"parameter {name!r} is larger than {cap} bytes", "too_large")
        return bytes.fromhex(body), "hex"
    if not _BASE64_TEXT.fullmatch(compact):
        raise ToolkitError(f"parameter {name!r} is not valid base64 text")
    body = compact.rstrip("=").replace("-", "+").replace("_", "/")
    if len(body) % 4 == 1:
        raise ToolkitError(f"parameter {name!r} is not valid base64 text")
    if len(body) * 3 // 4 > cap:
        raise ToolkitError(f"parameter {name!r} is larger than {cap} bytes", "too_large")
    try:
        return base64.b64decode(body + "=" * (-len(body) % 4)), "base64"
    except (binascii.Error, ValueError):
        raise ToolkitError(f"parameter {name!r} is not valid base64 text") from None


def _text_param(description: str) -> Param:
    return Param("text", "text", required=True, description=description, max_chars=_TEXT_CAP)


_LIMIT = Param("limit", "integer", default=_DEFAULT_LIMIT,
               description=f"Maximum entries returned per list (1 to {_MAX_LIMIT}).")
_OFFSET = Param("offset", "integer", default=0,
                description="Entries to skip before the returned page (for paging).")
_BODY_CHARS = Param("max_body_chars", "integer", default=_DEFAULT_BODY_CHARS,
                    description=f"Cut each request body after this many characters (0 to {_MAX_BODY_CHARS}).")
_BASE_URL = Param("base_url", "string", max_chars=_URL_CAP,
                  description="Absolute http(s) URL the request drafts are built against.")
_SIGNAL_LIMIT = Param("limit", "integer", default=_DEFAULT_SIGNALS,
                      description=f"Maximum signals returned, highest priority first (1 to {_MAX_SIGNALS}).")


# --------------------------------------------------------------------------- request drafts

def _element_sub(match: "re.Match[str]") -> str:
    name, attributes, value = match.group(1), match.group(2), match.group(3)
    text = value.strip()
    if not _SECRET_NAME.search(name.rpartition(":")[2]) or not text or _PLACEHOLDER.fullmatch(text):
        return match.group(0)
    return f"<{name}{attributes}>{_REDACTED}</{name}>"


def _attribute_sub(match: "re.Match[str]") -> str:
    name = match.group(1)
    # A namespace declaration holds a URI, whatever its prefix is called.
    if name.lower().startswith("xmlns") or not _SECRET_NAME.search(name.rpartition(":")[2]):
        return match.group(0)
    quote = match.group(3)[0]
    if _PLACEHOLDER.fullmatch(match.group(3)[1:-1].strip()):
        return match.group(0)
    return name + match.group(2) + quote + _REDACTED + quote


def _scrub_markup(body: str) -> str:
    """Mask the text of secret-named elements and attributes in an XML / HTML body."""
    if "<" not in body or len(body) > _MAX_MARKUP_CHARS:
        return body
    return _MARKUP_ATTRIBUTE.sub(_attribute_sub, _MARKUP_ELEMENT.sub(_element_sub, body))


def _display_headers(headers: Any, cuts: _Cuts) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not isinstance(headers, Mapping):
        return out
    for index, (key, value) in enumerate(headers.items()):
        if index >= _REQUEST_ITEMS or cuts.left <= 0:
            cuts.items += len(headers) - index
            break
        name = str(key)[:_KEY_CHARS]
        cuts.spend(name)
        if name.lower() in SENSITIVE_HEADERS or _SECRET_NAME.search(name):
            if str(value) != _REDACTED:
                cuts.masked += 1
            out[name] = cuts.fit(_REDACTED)
        else:
            out[name] = cuts.text(str(value), _REQUEST_CHARS)
    return out


def _display_body(body: Any, body_chars: int, shown: Dict[str, Any], cuts: _Cuts) -> None:
    if not isinstance(body, str):
        shown["body"] = None
        return
    window = body[:body_chars * 2 + _MASK_MARGIN]
    scrubbed = _scrub_markup(window)
    if scrubbed != window:
        cuts.masked += 1
    try:
        masked, count = redact_text(scrubbed)
    except Exception:
        cuts.masked += 1
        shown["body"] = cuts.fit(_WITHHELD)
        return
    if count:
        cuts.masked += count
        scrubbed = masked
    if len(body) > body_chars:
        cuts.strings += 1
        shown["body"] = cuts.fit(scrubbed[:body_chars])
        shown["body_truncated"] = True
        shown["body_chars"] = len(body)
    else:
        shown["body"] = cuts.fit(scrubbed)


def _display_requests(page: List[Any], body_chars: int, cuts: _Cuts) -> List[Dict[str, Any]]:
    """Request drafts in display form: masked headers, URL and body, everything cut to size."""
    def render(request: Any) -> Dict[str, Any]:
        data = to_jsonable(request.to_dict(redact=True))
        data = data if isinstance(data, dict) else {}
        shown: Dict[str, Any] = {}
        for key, value in data.items():
            if key == "headers":
                shown["headers"] = _display_headers(value, cuts)
            elif key == "url":
                shown["url"] = cuts.text(str(value or ""), _REQUEST_CHARS, url=True)
            elif key == "body":
                _display_body(value, body_chars, shown, cuts)
            else:
                shown[str(key)[:_KEY_CHARS]] = _shrink(value, cuts, items=_REQUEST_ITEMS,
                                                      chars=_REQUEST_CHARS)
        return shown

    return _page(page, cuts, render)


def _import_payload(result: ImportResult, args: Tuple[int, int, int], ctx: OpContext, *,
                    drop_meta: Tuple[str, ...] = (),
                    extra: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """The bounded, masked display form of one ``ImportResult``."""
    offset, limit, body_chars = args
    cuts = _Cuts()
    requests = list(result.requests)
    shown = _display_requests(requests[offset:offset + limit], body_chars, cuts)
    meta = dict(result.meta) if isinstance(result.meta, dict) else {}
    for key in drop_meta:
        meta.pop(key, None)
    skipped, skipped_omitted = _capped(result.skipped, _MAX_SKIPPED, cuts)
    warnings, warnings_omitted = _capped(result.warnings, _MAX_WARNINGS, cuts)
    payload: Dict[str, Any] = {"source": str(result.source)[:_KEY_CHARS]}
    if extra:
        payload.update(extra)
    payload.update({
        "summary": _bounded(result.summary(), cuts),
        "page": _page_info(offset, limit, len(shown), len(requests)),
        "requests": shown,
        "skipped": skipped,
        "skipped_omitted": skipped_omitted,
        "warnings": warnings,
        "warnings_omitted": warnings_omitted,
        "meta": _bounded(meta, cuts),
        "scope_applied": ctx.scope is not None,
    })
    return _finish(payload, cuts, _NOTE + " " + _MASK_NOTE)


def _signal_list(signals: Any, limit: int) -> List[Any]:
    """The first ``limit`` signals (highest review priority first) as bounded, masked dicts."""
    cuts = _Cuts()
    signals = list(signals) if isinstance(signals, (list, tuple)) else []
    return _page(signals[:limit], cuts, lambda signal: _bounded(signal, cuts, items=_REQUEST_ITEMS))


# --------------------------------------------------------------------------- scanner_reports

_SCANNER_TOOLS: Tuple[str, ...] = ("auto",) + tuple(scanner_reports.SUPPORTED_TOOLS)


def _csv_mapping(params: Mapping[str, Any], tool: str) -> Optional[dict]:
    mapping = params.get("mapping")
    if mapping is None:
        return None
    if tool != "csv":
        raise ToolkitError("parameter 'mapping' is only used with tool 'csv'")
    if not isinstance(mapping, dict) or not mapping:
        raise ToolkitError("parameter 'mapping' must be a JSON object of field to column")
    for key, column in mapping.items():
        if isinstance(column, bool) or not isinstance(column, (str, int)):
            raise ToolkitError("parameter 'mapping' must map each field to a header name or a "
                               f"column number (see {clip(key, 60)!r})")
    return mapping


def _scanner_result(params: Mapping[str, Any], ctx: OpContext) -> Any:
    tool = str(params.get("tool") or "auto")
    mapping = _csv_mapping(params, tool)
    text = _document(params)
    if mapping is not None:
        return _call(scanner_reports.import_generic_csv, text, mapping=mapping, scope=ctx.scope)
    return _call(scanner_reports.import_scanner_report, text,
                 tool=None if tool == "auto" else tool, scope=ctx.scope)


def _scope_label(issue: Mapping[str, Any], ctx: OpContext) -> str:
    """How ``ctx.scope`` relates to one candidate; code and package locations are not URLs."""
    if ctx.scope is None:
        return "no-scope"
    url = issue.get("url")
    if isinstance(url, str) and url:
        return "in-scope" if in_scope(url, ctx.scope) else "out-of-scope"
    host = issue.get("host")
    return "in-scope" if isinstance(host, str) and host else "not-checked"


def _run_scanner_reports_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    offset, limit = _paging(params)
    dedupe = bool(params.get("dedupe"))
    result = _scanner_result(params, ctx)
    cuts = _Cuts()
    issues = [issue for issue in result.issues if isinstance(issue, dict)]
    if dedupe:
        issues = _call(scanner_reports.dedupe_issues, issues)

    def render(issue: dict) -> Dict[str, Any]:
        shown = _bounded(issue, cuts, items=_REQUEST_ITEMS, chars=_ISSUE_CHARS)
        shown["scope"] = _scope_label(issue, ctx)
        return shown

    # The request stubs are small (method and URL), so they are rendered before the candidates.
    requests = list(result.requests)
    drafts = _display_requests(requests[offset:offset + limit], 0, cuts)
    page = _page(issues[offset:offset + limit], cuts, render)
    skipped, skipped_omitted = _capped(result.skipped, _MAX_SKIPPED, cuts)
    warnings, warnings_omitted = _capped(result.warnings, _MAX_WARNINGS, cuts)
    payload: Dict[str, Any] = {
        "tool": str(result.tool)[:_KEY_CHARS],
        "format": str(result.format)[:_KEY_CHARS],
        "summary": _bounded(result.summary(), cuts),
        "deduplicated": dedupe,
        "page": {"offset": offset, "limit": limit,
                 "issues": {"returned": len(page), "total": len(issues),
                            "omitted": max(0, len(issues) - len(page))},
                 "requests": {"returned": len(drafts), "total": len(requests),
                              "omitted": max(0, len(requests) - len(drafts))}},
        "issues": page,
        "requests": drafts,
        "skipped": skipped,
        "skipped_omitted": max(skipped_omitted, result.skipped_total - len(skipped)),
        "skip_reasons": _bounded(dict(sorted(result.skip_counts.items())), cuts),
        "warnings": warnings,
        "warnings_omitted": warnings_omitted,
        "meta": _bounded(result.meta, cuts),
        "scope_applied": ctx.scope is not None,
    }
    return _finish(payload, cuts, scanner_reports.VERIFY_NOTE + " " + _NOTE + " " + _MASK_NOTE)


def _run_scanner_reports_signals(params: Dict[str, Any], ctx: OpContext) -> List[Any]:
    limit = _int_in(params, "limit", 1, _MAX_SIGNALS)
    result = _scanner_result(params, ctx)
    issues = [issue for issue in result.issues if isinstance(issue, dict)]
    if bool(params.get("dedupe")):
        issues = _call(scanner_reports.dedupe_issues, issues)
    return _signal_list(_call(scanner_reports.to_signals, issues), limit)


def _run_scanner_reports_detect(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    detected = scanner_reports.detect_report_format(_document(params))
    return {"tool": detected, "recognised": detected is not None,
            "known_tools": list(scanner_reports.SUPPORTED_TOOLS)}


# --------------------------------------------------------------------------- proto

_PROTO_MODES: Tuple[str, ...] = ("auto", "rest", "grpc", "both")
_WIRE_ENCODINGS: Tuple[str, ...] = ("auto", "base64", "hex")


def _proto_source(params: Mapping[str, Any]) -> Any:
    """One ``.proto`` text, or a ``{label: text}`` mapping of several files."""
    files = params.get("files")
    text = params.get("text")
    has_text = isinstance(text, str) and bool(text.strip())
    if files is None:
        if not has_text:
            raise ToolkitError("give the proto text in 'text' or several files in 'files'",
                               "missing_parameter")
        return text
    if has_text:
        raise ToolkitError("give either 'text' or 'files', not both")
    if not isinstance(files, dict) or not files:
        raise ToolkitError("parameter 'files' must be a non-empty JSON object of name to proto text")
    if len(files) > _MAX_PROTO_FILES:
        raise ToolkitError(f"parameter 'files' holds more than {_MAX_PROTO_FILES} files", "too_large")
    for name, content in files.items():
        if not isinstance(name, str) or not isinstance(content, str):
            raise ToolkitError("parameter 'files' must map each name to proto text "
                               f"(see {clip(name, 60)!r})")
    return files


def _run_proto_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    args = _request_args(params)
    result = _call(proto.import_proto, _proto_source(params),
                   base_url=_optional_text(params, "base_url"), scope=ctx.scope,
                   mode=str(params.get("mode") or "auto"))
    return _import_payload(result, args, ctx)


def _is_opaque(value: str) -> bool:
    """True for a string that is one long token-like run (a shape heuristic)."""
    if len(value) < _OPAQUE_MIN or not _OPAQUE_TEXT.fullmatch(value):
        return False
    if _UUID_TEXT.fullmatch(value) or _PATH_TEXT.fullmatch(value):
        return False
    digit = any(c.isdigit() for c in value)
    upper = any(c.isupper() for c in value)
    lower = any(c.islower() for c in value)
    return digit and ((upper and lower) or (len(value) >= 32 and (upper or lower)))


def _decoded_text(value: str, cuts: _Cuts, secret: bool) -> str:
    if secret:
        if value:
            cuts.masked += 1
            return cuts.fit(_REDACTED)
        return cuts.fit(value)
    token = value.strip()
    if _is_opaque(token):
        cuts.masked += 1
        return cuts.fit(redact(token))
    return cuts.text(value, _DECODE_CHARS)


def _decoded_bytes(value: str, cuts: _Cuts, secret: bool) -> str:
    """A ``bytes`` value (base64 text): short values are shown, longer ones are masked."""
    if secret or len(value) > _BYTES_KEEP:
        cuts.masked += 1
        return cuts.fit(_REDACTED if secret else redact(value))
    return cuts.fit(value)


def _decoded(value: Any, cuts: _Cuts, *, secret: bool = False, depth: int = 0) -> Any:
    """Bounded copy of a decoded message with credential-shaped values masked."""
    if isinstance(value, str):
        return _decoded_text(value, cuts, secret)
    if value is None or isinstance(value, bool):
        return _number(value, cuts)
    if isinstance(value, (int, float)):
        if secret:
            cuts.masked += 1
            return cuts.fit(_REDACTED)
        return _number(value, cuts)
    if depth >= _DECODE_TREE_DEPTH:
        cuts.items += 1
        return _TOO_DEEP
    if isinstance(value, Mapping):
        # A schema-less entry: {"number", "wire_type", "value"} and "kind" for length-delimited data.
        raw_bytes = "wire_type" in value and "number" in value and value.get("kind") == "bytes"
        out: Dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= _DECODE_ITEMS or cuts.left <= 0:
                cuts.items += len(value) - index
                break
            name = str(key)[:_KEY_CHARS]
            cuts.spend(name)
            if raw_bytes and name == "value" and isinstance(item, str):
                out[name] = _decoded_bytes(item, cuts, secret)
            else:
                hidden = secret or (name != "@raw" and bool(_SECRET_NAME.search(name)))
                out[name] = _decoded(item, cuts, secret=hidden, depth=depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        kept: List[Any] = []
        for index, item in enumerate(value):
            if index >= _DECODE_ITEMS or cuts.left <= 0:
                cuts.items += len(value) - index
                break
            cuts.left -= 2
            kept.append(_decoded(item, cuts, secret=secret, depth=depth + 1))
        return kept
    return cuts.text(str(value)[:_DECODE_CHARS], _DECODE_CHARS)


class _Schema:
    """Field lookup for a schema-driven decode: which fields are bytes, which are messages."""

    __slots__ = ("proto_set", "_fields")

    def __init__(self, proto_set: Any) -> None:
        self.proto_set = proto_set
        self._fields: Dict[str, Dict[str, Any]] = {}

    def message(self, name: Any) -> Any:
        """The message with this full name, or with this unambiguous trailing name, else ``None``."""
        if not isinstance(name, str) or not name:
            return None
        found = self.proto_set.find_message(name)
        if found is not None:
            return found
        suffix = "." + name.lstrip(".")
        matches = [full for full in self.proto_set.messages if full.endswith(suffix)]
        return self.proto_set.messages[matches[0]] if len(matches) == 1 else None

    def field(self, message: Any, name: str) -> Any:
        key = str(getattr(message, "full_name", ""))
        index = self._fields.get(key)
        if index is None:
            index = {str(getattr(item, "name", "")): item for item in getattr(message, "fields", [])}
            self._fields[key] = index
        return index.get(name)


def _typed_field(item: Any, cuts: _Cuts, field: Any, schema: _Schema, secret: bool,
                 depth: int) -> Any:
    """One field value of a schema-driven decode; maps and repeated fields are walked here."""
    is_map = getattr(field, "kind", "") == "map"
    type_name = getattr(field, "map_value_type" if is_map else "type_name", "")
    kind = getattr(field, "map_value_kind" if is_map else "kind", "")
    resolved = getattr(field, "map_value_resolved" if is_map else "resolved_type", "")
    child = schema.message(resolved) if kind == "message" else None

    def one(value: Any, level: int) -> Any:
        if type_name == "bytes" and isinstance(value, str):
            return _decoded_bytes(value, cuts, secret)
        if child is not None and isinstance(value, Mapping):
            return _typed(value, cuts, child, schema, secret=secret, depth=level)
        return _decoded(value, cuts, secret=secret, depth=level)

    if depth >= _DECODE_TREE_DEPTH:
        cuts.items += 1
        return _TOO_DEEP
    if is_map and isinstance(item, Mapping):
        out: Dict[str, Any] = {}
        for index, (key, value) in enumerate(item.items()):
            if index >= _DECODE_ITEMS or cuts.left <= 0:
                cuts.items += len(item) - index
                break
            name = str(key)[:_KEY_CHARS]
            cuts.spend(name)
            out[name] = one(value, depth + 1)
        return out
    if isinstance(item, (list, tuple)):
        kept: List[Any] = []
        for index, value in enumerate(item):
            if index >= _DECODE_ITEMS or cuts.left <= 0:
                cuts.items += len(item) - index
                break
            cuts.left -= 2
            kept.append(one(value, depth + 1))
        return kept
    return one(item, depth)


def _typed(value: Any, cuts: _Cuts, message: Any, schema: _Schema, *, secret: bool = False,
           depth: int = 0) -> Any:
    """``_decoded`` for a schema-driven result, where the schema names the bytes fields."""
    if message is None or not isinstance(value, Mapping) or depth >= _DECODE_TREE_DEPTH:
        return _decoded(value, cuts, secret=secret, depth=depth)
    out: Dict[str, Any] = {}
    for index, (key, item) in enumerate(value.items()):
        if index >= _DECODE_ITEMS or cuts.left <= 0:
            cuts.items += len(value) - index
            break
        name = str(key)[:_KEY_CHARS]
        cuts.spend(name)
        field = None if name == "@raw" else schema.field(message, name)
        hidden = secret or (name != "@raw" and bool(_SECRET_NAME.search(name)))
        if field is None:
            out[name] = _decoded(item, cuts, secret=hidden, depth=depth + 1)
        else:
            out[name] = _typed_field(item, cuts, field, schema, hidden, depth + 1)
    return out


def _masked_message(decoded: Any, cuts: _Cuts, message_type: Optional[str], proto_set: Any) -> Any:
    if proto_set is None or not message_type:
        return _decoded(decoded, cuts)
    schema = _Schema(proto_set)
    return _typed(decoded, cuts, schema.message(message_type), schema)


def _decode_args(params: Mapping[str, Any]) -> Tuple[int, Optional[str], Any]:
    """Validated ``(max_depth, message_type, proto_set)``; the schema is parsed here."""
    depth = _int_in(params, "max_depth", 1, _MAX_DECODE_DEPTH)
    message_type = _optional_text(params, "message_type")
    schema = params.get("schema")
    if not isinstance(schema, str) or not schema.strip():
        if message_type:
            raise ToolkitError("parameter 'message_type' needs the proto text in 'schema'")
        return depth, None, None
    proto_set = _call(proto.merge_protos, {"schema.proto": schema})
    if not message_type:
        names = ", ".join(clip(name, 80) for name in sorted(proto_set.messages)[:20])
        raise ToolkitError("parameter 'schema' needs 'message_type'; the schema defines: "
                           + (names or "no messages"))
    return depth, message_type, proto_set


def _wire_params() -> Tuple[Param, ...]:
    return (
        Param("encoding", "enum", default="auto", choices=_WIRE_ENCODINGS,
              description="Encoding of 'data'; auto reads even-length hex digits as hex, else base64."),
        Param("schema", "text", max_chars=_MAX_SCHEMA_CHARS,
              description="Optional .proto text that defines 'message_type' (imports are not read)."),
        Param("message_type", "string", max_chars=300,
              description="Message type to decode as (full name, or an unambiguous trailing name)."),
        Param("max_depth", "integer", default=_DEFAULT_DECODE_DEPTH,
              description=f"Nesting depth decoded; deeper messages stay bytes (1 to {_MAX_DECODE_DEPTH})."),
    )


def _run_proto_decode_message(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    depth, message_type, proto_set = _decode_args(params)
    raw, encoding = _binary(_document(params, "data"), str(params.get("encoding") or "auto"),
                            _MAX_WIRE_BYTES, "data")
    decoded = _call(proto.decode_message, raw, message_type, proto_set, max_depth=depth)
    cuts = _Cuts()
    payload: Dict[str, Any] = {
        "encoding": encoding,
        "bytes": len(raw),
        "message_type": message_type,
        "schema_used": proto_set is not None,
        "max_depth": depth,
        "message": _masked_message(decoded, cuts, message_type, proto_set),
    }
    return _finish(payload, cuts, _DECODE_NOTE)


def _frames(params: Mapping[str, Any]) -> Tuple[list, str]:
    """The frames of the supplied body and the encoding that was used for ``data``."""
    text = _document(params, "data")
    encoding = str(params.get("encoding") or "auto")
    try:
        raw, encoding = _binary(text, encoding, _MAX_WIRE_BYTES, "data")
    except ToolkitError as error:
        compact = "".join(text.split())
        # A grpc-web-text body is a run of padded base64 chunks; the importer joins them.
        if (encoding == "hex" or error.code != "invalid_input" or "=" not in compact
                or not _BASE64_STREAM.fullmatch(compact)):
            raise
        if len(compact) * 3 // 4 > _MAX_WIRE_BYTES:
            raise ToolkitError(f"parameter 'data' is larger than {_MAX_WIRE_BYTES} bytes",
                               "too_large") from None
        return _call(proto.decode_grpc_frames, compact), "base64"
    return _call(proto.decode_grpc_frames, raw), encoding


def _run_proto_decode_frames(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    limit = _int_in(params, "limit", 1, _MAX_FRAMES)
    depth, message_type, proto_set = _decode_args(params)
    decode = params.get("decode") is not False
    frames, encoding = _frames(params)
    frames = frames if isinstance(frames, list) else []
    cuts = _Cuts()

    def render(frame: Any) -> Dict[str, Any]:
        frame = dict(frame) if isinstance(frame, dict) else {}
        payload_b64 = frame.pop("payload_b64", None)
        entry = _decoded(frame, cuts)
        if not isinstance(payload_b64, str):
            return entry
        try:
            payload = base64.b64decode(payload_b64)
        except (binascii.Error, ValueError):
            payload = b""
        entry["payload_bytes"] = len(payload)
        # A frame that could not be delimited or inflated holds no message to decode.
        if decode and frame.get("kind") == "data" and "error" not in frame:
            try:
                message = proto.decode_message(payload, message_type, proto_set, max_depth=depth)
            except ValueError as exc:
                entry["decode_error"] = cuts.fit(clip(str(exc), 240))
            else:
                entry["message"] = _masked_message(message, cuts, message_type, proto_set)
        return entry

    shown = _page(frames[:limit], cuts, render)
    result: Dict[str, Any] = {
        "encoding": encoding,
        "message_type": message_type,
        "schema_used": proto_set is not None,
        "frames_total": len(frames),
        "frames_returned": len(shown),
        "frames_omitted": max(0, len(frames) - len(shown)),
        "frames": shown,
    }
    return _finish(result, cuts, _DECODE_NOTE + " Raw frame payloads are not returned.")


# --------------------------------------------------------------------------- wsdl

_SERVICE_FORMATS: Tuple[str, ...] = ("auto", "wsdl", "wadl")


def _service_format(params: Mapping[str, Any], text: str) -> str:
    fmt = str(params.get("format") or "auto")
    if fmt != "auto":
        return fmt
    detected = wsdl.detect_service_description(text)
    if detected is None:
        raise ToolkitError("not a WSDL or WADL description (the root element must be "
                           "definitions, description or application)")
    return "wadl" if detected == "wadl" else "wsdl"


def _service_result(params: Mapping[str, Any], ctx: OpContext) -> Tuple[ImportResult, str]:
    text = _document(params)
    fmt = _service_format(params, text)
    importer = wsdl.import_wadl if fmt == "wadl" else wsdl.import_wsdl
    result = _call(importer, text, base_url=_optional_text(params, "base_url"), scope=ctx.scope)
    return result, fmt


def _run_wsdl_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    args = _request_args(params)
    result, fmt = _service_result(params, ctx)
    return _import_payload(result, args, ctx, drop_meta=("operations", "security_hints"),
                           extra={"format": fmt})


def _run_wsdl_inventory(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    offset, limit = _paging(params)
    result, fmt = _service_result(params, ctx)
    cuts = _Cuts()
    meta = dict(result.meta) if isinstance(result.meta, dict) else {}
    inventory = meta.pop("operations", [])
    inventory = inventory if isinstance(inventory, list) else []
    meta.pop("security_hints", None)
    page = _page(inventory[offset:offset + limit], cuts,
                 lambda item: _bounded(item, cuts, items=_REQUEST_ITEMS))
    skipped, skipped_omitted = _capped(result.skipped, _MAX_SKIPPED, cuts)
    warnings, warnings_omitted = _capped(result.warnings, _MAX_WARNINGS, cuts)
    payload: Dict[str, Any] = {
        "source": str(result.source)[:_KEY_CHARS],
        "format": fmt,
        "document": _bounded(meta, cuts),
        "page": _page_info(offset, limit, len(page), len(inventory)),
        "operations": page,
        "skipped": skipped,
        "skipped_omitted": skipped_omitted,
        "warnings": warnings,
        "warnings_omitted": warnings_omitted,
        "scope_applied": ctx.scope is not None,
    }
    return _finish(payload, cuts, _NOTE + " " + _MASK_NOTE)


def _run_wsdl_signals(params: Dict[str, Any], ctx: OpContext) -> List[Any]:
    limit = _int_in(params, "limit", 1, _MAX_SIGNALS)
    source_url = _http_url(params, "source_url")
    text = _document(params)
    if _service_format(params, text) == "wadl":
        signals = _call(wsdl.analyze_wadl, _call(wsdl.parse_wadl, text),
                        source_url=source_url, scope=ctx.scope)
    else:
        signals = _call(wsdl.analyze_wsdl, _call(wsdl.parse_wsdl, text),
                        source_url=source_url, scope=ctx.scope)
    return _signal_list(signals, limit)


# --------------------------------------------------------------------------- evidence_pack

def _created_at(params: Mapping[str, Any], ctx: OpContext) -> str:
    """The supplied creation time, else the injected clock; the wall clock is never read."""
    given = _optional_text(params, "created_at")
    if given is not None:
        return given
    now = ctx.now
    if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
        return ""
    try:
        return datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return ""


def _item_text(item: Mapping[str, Any], key: str, label: str, limit: int = 0) -> str:
    value = item.get(key)
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ToolkitError(f"{label}: {key!r} must be text")
    if limit and len(value) > limit:
        raise ToolkitError(f"{label}: {key!r} is too long (limit {limit} characters)", "too_large")
    return value


def _add_item(pack: Any, item: Any, index: int) -> None:
    label = f"item {index + 1}"
    if not isinstance(item, dict):
        raise ToolkitError(f"{label} must be a JSON object")
    unknown = sorted(str(key) for key in item if key not in _ITEM_KEYS)
    if unknown:
        raise ToolkitError(f"{label}: unknown key {clip(unknown[0], 60)!r}")
    fields = {key: _item_text(item, key, label, limit) for key, limit in _ITEM_FIELD_CHARS.items()}
    if not fields["name"].strip():
        raise ToolkitError(f"{label}: 'name' is required (a label, never a path that is opened)")
    kind = item.get("kind")
    text = item.get("text")
    encoded = item.get("content_base64")
    if "request" in item or "response" in item:
        if kind not in (None, "http-exchange") or text is not None or encoded is not None:
            raise ToolkitError(f"{label}: an exchange takes 'request' and 'response' only "
                               "(kind 'http-exchange' or none)")
        if fields["media_type"]:
            raise ToolkitError(f"{label}: an exchange is stored as text/plain")
        combined = item.get("combined", False)
        if not isinstance(combined, bool):
            raise ToolkitError(f"{label}: 'combined' must be true or false")
        _call(evidence_pack.add_exchange, pack, _item_text(item, "request", label),
              _item_text(item, "response", label), name=fields["name"],
              captured_at=fields["captured_at"], description=fields["description"],
              source=fields["source"], combined=combined)
        return
    if "combined" in item:
        raise ToolkitError(f"{label}: 'combined' is only used with 'request' / 'response'")
    if not isinstance(kind, str) or kind not in evidence_pack.KINDS:
        raise ToolkitError(f"{label}: 'kind' must be one of {', '.join(evidence_pack.KINDS)}")
    if (text is None) == (encoded is None):
        raise ToolkitError(f"{label}: give exactly one of 'text' and 'content_base64'")
    if encoded is None:
        if kind == "screenshot":
            raise ToolkitError(f"{label}: a screenshot is binary; give it as 'content_base64'")
        content: Any = _item_text(item, "text", label)
    else:
        if kind not in ("screenshot", "file"):
            raise ToolkitError(f"{label}: 'content_base64' is only for kinds screenshot and file")
        if not isinstance(encoded, str):
            raise ToolkitError(f"{label}: 'content_base64' must be base64 text")
        try:
            content, _encoding = _binary(encoded, "base64", evidence_pack.MAX_ENTRY_BYTES,
                                         "content_base64")
        except ToolkitError as error:
            raise ToolkitError(f"{label}: {error}", error.code) from None
    # Items are always stored redacted here: redact=False is not offered.
    _call(pack.add, _call(evidence_pack.EvidenceItem, kind=kind, content=content, **fields))


def _pack(params: Mapping[str, Any], ctx: OpContext) -> Any:
    """An in-memory ``EvidencePack`` from the parameters; nothing is read from disk."""
    items = params.get("items")
    if not isinstance(items, list) or not items:
        raise ToolkitError("parameter 'items' must be a non-empty JSON array of item objects")
    if len(items) > evidence_pack.MAX_ITEMS:
        raise ToolkitError(f"a pack holds at most {evidence_pack.MAX_ITEMS} items", "too_large")
    pack = evidence_pack.EvidencePack(
        finding_title=_optional_text(params, "title") or "",
        researcher_handle=_optional_text(params, "researcher_handle") or "",
        program_name=_optional_text(params, "program_name") or "",
        created_at=_created_at(params, ctx),
        mask_personal_data=bool(params.get("mask_personal_data")),
    )
    statement = _optional_text(params, "attestation")
    if statement is not None:
        pack.attestation = statement
    # attestation_confirmed stays False: only the researcher can confirm the statement.
    for index, item in enumerate(items):
        _add_item(pack, item, index)
    return pack


def _checks(pack: Any, cuts: _Cuts) -> Dict[str, Any]:
    checks = evidence_pack.preflight(pack)
    checks = checks if isinstance(checks, list) else []
    counts = {"error": 0, "warning": 0, "info": 0}
    for check in checks:
        level = getattr(check, "level", "")
        counts[level] = counts.get(level, 0) + 1
    shown, omitted = _capped(checks, _MAX_CHECKS, cuts)
    return {"counts": _bounded(counts, cuts), "checks": shown, "checks_omitted": omitted}


def _index_text(pack: Any, cuts: _Cuts) -> str:
    index = _call(evidence_pack.render_index_markdown, pack)
    return cuts.text(str(index), _MAX_INDEX_CHARS)


def _run_evidence_pack_build(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    pack = _pack(params, ctx)
    include_archive = bool(params.get("include_archive"))
    manifest = _call(evidence_pack.build_manifest, pack)
    archive: Dict[str, Any] = {"included": False,
                               "reason": "not requested; set include_archive to get the zip archive"}
    encoded = ""
    if include_archive:
        data = _call(evidence_pack.build_zip, pack)
        archive = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                   "self_check_ok": bool(evidence_pack.verify_zip(data).ok)}
        if len(data) <= _MAX_ARCHIVE_BYTES:
            encoded = base64.b64encode(data).decode("ascii")
            archive.update({"included": True, "encoding": "base64"})
        else:
            archive.update({
                "included": False,
                "reason": (f"the archive is {len(data)} bytes, above the {_MAX_ARCHIVE_BYTES}-byte "
                           "return limit; only the manifest and the index are returned"),
            })
    cuts = _Cuts(_ARCHIVE_RESULT_BUDGET if encoded else _OUTPUT_BUDGET)
    payload: Dict[str, Any] = {
        "manifest": _bounded(manifest, cuts, items=evidence_pack.MAX_ITEMS, chars=_ISSUE_CHARS),
        "index_markdown": _index_text(pack, cuts),
        "preflight": _checks(pack, cuts),
        "attestation_confirmed": False,
        "archive": archive,
    }
    if encoded:
        archive["data_base64"] = encoded
    return _finish(payload, cuts, _PACK_NOTE + " " + _CHECK_NOTE)


def _run_evidence_pack_preflight(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    pack = _pack(params, ctx)
    cuts = _Cuts()
    payload = _checks(pack, cuts)
    payload["items"] = len(pack.items)
    payload["attestation_confirmed"] = False
    return _finish(payload, cuts, _CHECK_NOTE + " " + _PACK_NOTE)


def _run_evidence_pack_index(params: Dict[str, Any], ctx: OpContext) -> str:
    return _index_text(_pack(params, ctx), _Cuts())


def _run_evidence_pack_verify(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    data, _encoding = _binary(_document(params, "archive_base64"), "base64", _MAX_VERIFY_BYTES,
                              "archive_base64")
    report = evidence_pack.verify_zip(data)      # hostile input never raises there
    described = to_jsonable(report)
    described = described if isinstance(described, dict) else {}
    problems = described.pop("problems", [])
    cuts = _Cuts()
    shown, omitted = _capped(problems, _MAX_CHECKS, cuts)
    payload: Dict[str, Any] = {
        "ok": bool(getattr(report, "ok", False)),
        "archive_bytes": len(data),
        "archive_sha256": hashlib.sha256(data).hexdigest(),
        "report": _bounded(described, cuts),
        "problems": shown,
        "problems_omitted": omitted,
    }
    return _finish(payload, cuts,
                   "Verified in memory; nothing was extracted to disk and nothing was submitted. "
                   "The hashes detect accidental change, they are not a signature. " + _CHECK_NOTE)


# --------------------------------------------------------------------------- examples

_EX_ZAP = json.dumps({
    "@version": "2.14.0",
    "@generated": "Mon, 1 Jan 2024 10:00:00",
    "site": [{
        "@name": "https://app.example.com", "@host": "app.example.com", "@port": "443",
        "@ssl": "true",
        "alerts": [
            {"pluginid": "10038", "alertRef": "10038",
             "alert": "Content Security Policy (CSP) Header Not Set",
             "name": "Content Security Policy (CSP) Header Not Set",
             "riskcode": "2", "confidence": "3", "riskdesc": "Medium (High)",
             "desc": "<p>The response does not set a Content-Security-Policy header.</p>",
             "instances": [
                 {"uri": "https://app.example.com/orders/17", "method": "GET", "param": "",
                  "attack": "", "evidence": ""},
                 {"uri": "https://app.example.com/orders/18", "method": "GET", "param": "",
                  "attack": "", "evidence": ""},
             ],
             "count": "2", "solution": "<p>Set the header on every HTML response.</p>",
             "reference": "<p>https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP</p>",
             "cweid": "693", "wascid": "15"},
            {"pluginid": "10010", "alertRef": "10010", "alert": "Cookie No HttpOnly Flag",
             "name": "Cookie No HttpOnly Flag", "riskcode": "1", "confidence": "2",
             "riskdesc": "Low (Medium)",
             "desc": "<p>A cookie was set without the HttpOnly flag.</p>",
             "instances": [{"uri": "https://app.example.com/login", "method": "POST",
                            "param": "theme", "attack": "", "evidence": "Set-Cookie: theme"}],
             "count": "1", "solution": "<p>Set HttpOnly on session cookies.</p>",
             "reference": "", "cweid": "1004", "wascid": "13"},
        ],
    }],
})

_EX_PROTO = (
    "syntax = \"proto3\";\n"
    "package shop.v1;\n"
    "\n"
    "import \"google/api/annotations.proto\";\n"
    "\n"
    "message GetOrderRequest { string order_id = 1; }\n"
    "message CreateOrderRequest { string sku = 1; int32 quantity = 2; }\n"
    "message Customer { string email = 1; string display_name = 2; }\n"
    "message Order {\n"
    "  string id = 1;\n"
    "  int64 total_cents = 2;\n"
    "  repeated string tags = 3;\n"
    "  Customer customer = 4;\n"
    "}\n"
    "\n"
    "service OrderService {\n"
    "  rpc GetOrder(GetOrderRequest) returns (Order) {\n"
    "    option (google.api.http) = { get: \"/v1/orders/{order_id}\" };\n"
    "  }\n"
    "  rpc CreateOrder(CreateOrderRequest) returns (Order);\n"
    "  rpc WatchOrders(GetOrderRequest) returns (stream Order);\n"
    "}\n"
)

# One shop.v1.Order message, and the same message as a gRPC-Web body with a trailers frame.
_EX_MESSAGE_B64 = "CgZvcmQtMTcQzw8aBGdpZnQaB2V4cHJlc3MiFgoPYm9iQGV4YW1wbGUuY29tEgNCb2I="
_EX_FRAMES_B64 = ("AAAAADIKBm9yZC0xNxDPDxoEZ2lmdBoHZXhwcmVzcyIWCg9ib2JAZXhhbXBsZS5jb20SA0JvYoAAAAAi"
                  "Z3JwYy1zdGF0dXM6IDANCmdycGMtbWVzc2FnZTogT0sNCg==")

_EX_WSDL = (
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
    "<definitions name=\"OrderService\" targetNamespace=\"http://example.com/orders\"\n"
    "    xmlns=\"http://schemas.xmlsoap.org/wsdl/\"\n"
    "    xmlns:soap=\"http://schemas.xmlsoap.org/wsdl/soap/\"\n"
    "    xmlns:tns=\"http://example.com/orders\"\n"
    "    xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\">\n"
    "  <types>\n"
    "    <xsd:schema targetNamespace=\"http://example.com/orders\" elementFormDefault=\"qualified\">\n"
    "      <xsd:element name=\"GetOrder\"><xsd:complexType><xsd:sequence>\n"
    "        <xsd:element name=\"orderId\" type=\"xsd:int\"/>\n"
    "        <xsd:element name=\"comment\" type=\"xsd:string\" minOccurs=\"0\"/>\n"
    "      </xsd:sequence></xsd:complexType></xsd:element>\n"
    "      <xsd:element name=\"GetOrderResponse\"><xsd:complexType><xsd:sequence>\n"
    "        <xsd:element name=\"total\" type=\"xsd:decimal\"/>\n"
    "      </xsd:sequence></xsd:complexType></xsd:element>\n"
    "    </xsd:schema>\n"
    "  </types>\n"
    "  <message name=\"GetOrderIn\"><part name=\"parameters\" element=\"tns:GetOrder\"/></message>\n"
    "  <message name=\"GetOrderOut\"><part name=\"parameters\" element=\"tns:GetOrderResponse\"/></message>\n"
    "  <portType name=\"OrderPort\">\n"
    "    <operation name=\"GetOrder\">\n"
    "      <input message=\"tns:GetOrderIn\"/><output message=\"tns:GetOrderOut\"/>\n"
    "    </operation>\n"
    "  </portType>\n"
    "  <binding name=\"OrderBinding\" type=\"tns:OrderPort\">\n"
    "    <soap:binding style=\"document\" transport=\"http://schemas.xmlsoap.org/soap/http\"/>\n"
    "    <operation name=\"GetOrder\">\n"
    "      <soap:operation soapAction=\"http://example.com/orders/GetOrder\"/>\n"
    "      <input><soap:body use=\"literal\"/></input><output><soap:body use=\"literal\"/></output>\n"
    "    </operation>\n"
    "  </binding>\n"
    "  <service name=\"OrderService\">\n"
    "    <port name=\"OrderPort\" binding=\"tns:OrderBinding\">\n"
    "      <soap:address location=\"http://api.example.com/soap/orders\"/>\n"
    "    </port>\n"
    "  </service>\n"
    "</definitions>\n"
)

_EX_WADL = (
    "<?xml version=\"1.0\"?>\n"
    "<application xmlns=\"http://wadl.dev.java.net/2009/02\"\n"
    "    xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\">\n"
    "  <resources base=\"https://api.example.com/v1/\">\n"
    "    <resource path=\"orders/{orderId}\">\n"
    "      <param name=\"orderId\" style=\"template\" type=\"xsd:int\" required=\"true\"/>\n"
    "      <method name=\"GET\" id=\"getOrder\">\n"
    "        <request><param name=\"expand\" style=\"query\" type=\"xsd:string\"/></request>\n"
    "        <response status=\"200\"><representation mediaType=\"application/json\"/></response>\n"
    "      </method>\n"
    "      <method name=\"DELETE\" id=\"deleteOrder\"/>\n"
    "    </resource>\n"
    "    <resource path=\"orders\">\n"
    "      <method name=\"POST\" id=\"createOrder\">\n"
    "        <request><representation mediaType=\"application/json\"/></request>\n"
    "      </method>\n"
    "    </resource>\n"
    "  </resources>\n"
    "</application>\n"
)

# A made-up bearer value, built from pieces, so the example shows a redaction.
_EX_BEARER = "example" + "-session-" + "0" * 16
_EX_ITEMS = [
    {"name": "01-read-order",
     "request": ("GET /api/orders/17 HTTP/1.1\r\nHost: app.example.com\r\n"
                 "Authorization: Bearer " + _EX_BEARER + "\r\nAccept: application/json\r\n\r\n"),
     "response": ("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                  "{\"id\": 17, \"owner\": \"account-a\", \"total\": 19.99}"),
     "captured_at": "2024-01-01T09:58:00Z",
     "description": "Order 17 of test account A, read with the session of test account B"},
    {"kind": "note", "name": "steps.md",
     "text": ("1. Sign in as test account B.\n2. Request order 17, which belongs to test account A.\n"
              "3. The order is returned.\n"),
     "description": "Reproduction steps"},
]
_EX_PACK = {
    "title": "Order details are readable across test accounts",
    "researcher_handle": "researcher",
    "program_name": "Example Program",
    "created_at": "2024-01-01T10:00:00Z",
    "items": _EX_ITEMS,
}


def _example_archive() -> str:
    """A small valid pack (stored, not compressed, so the bytes do not depend on zlib)."""
    pack = evidence_pack.EvidencePack(finding_title=_EX_PACK["title"],
                                      created_at=_EX_PACK["created_at"])
    pack.add(evidence_pack.EvidenceItem(kind="note", name="steps.md", content=_EX_ITEMS[1]["text"],
                                        description="Reproduction steps"))
    return base64.b64encode(evidence_pack.build_zip(pack, compress=False)).decode("ascii")


# --------------------------------------------------------------------------- catalogue

def _op(group: str, name: str, title: str, summary: str,
        run: Callable[[Dict[str, Any], OpContext], Any], params: Tuple[Param, ...],
        tags: Tuple[str, ...], example: Mapping[str, Any], returns: str = "json") -> Operation:
    return Operation(id=f"{group}.{name}", title=title, summary=summary, run=run, params=params,
                     returns=returns, tags=tags, example=example)


def operations() -> List[Operation]:
    """The offline operations of this module, in a stable order."""
    report = _text_param("Saved scanner report: ZAP XML / JSON, SARIF, Nikto, WPScan, testssl.sh, "
                         "Trivy or Semgrep JSON, or a findings CSV with a header row.")
    tool = Param("tool", "enum", default="auto", choices=_SCANNER_TOOLS,
                 description="Scanner that wrote the report; auto detects it from the structure.")
    mapping = Param("mapping", "json",
                    description="CSV only (tool csv): JSON object of field to header name or column number.")
    dedupe = Param("dedupe", "boolean", default=False,
                   description="Collapse candidates with the same tool, rule, URL family and parameter.")
    description = _text_param("WSDL 1.1 / 2.0 or WADL document (XML text); nothing it points at is read.")
    service_format = Param("format", "enum", default="auto", choices=_SERVICE_FORMATS,
                           description="Description format; auto reads it from the root element.")
    wire = Param("data", "text", required=True, max_chars=_WIRE_TEXT_CAP,
                 description=f"Captured bytes as base64 or hex text (at most {_MAX_WIRE_BYTES} bytes decoded).")
    pack_params = (
        Param("items", "json", required=True,
              description="JSON array of items: {kind, name, text or content_base64, description, "
                          "captured_at, source, media_type} or {name, request, response, combined}."),
        Param("title", "string", max_chars=300, description="Finding title shown in the manifest."),
        Param("researcher_handle", "string", max_chars=120,
              description="Researcher handle shown in the manifest."),
        Param("program_name", "string", max_chars=200, description="Program name shown in the manifest."),
        Param("created_at", "string", max_chars=64,
              description="ISO 8601 creation time; the wall clock is never read."),
        Param("attestation", "text", max_chars=_MAX_ATTESTATION_CHARS,
              description="Collection statement for the researcher to confirm by hand; never confirmed here."),
        Param("mask_personal_data", "boolean", default=False,
              description="Also mask other people's personal data that the PII scan recognises in text items."),
    )
    return [
        _op(_IMPORTERS, "scanner_reports_import", "Import scanner report",
            "Parses a saved scanner report (ZAP, SARIF, Nikto, WPScan, testssl.sh, Trivy, Semgrep "
            "or a findings CSV) offline into unverified leads to check by hand; no scanner is run "
            "and nothing is sent.",
            _run_scanner_reports_import, (report, tool, mapping, dedupe, _LIMIT, _OFFSET),
            ("scanner", "report", "import", "candidates"), {"text": _EX_ZAP, "dedupe": True}),
        _op(_IMPORTERS, "scanner_reports_signals", "Scanner report signals",
            "Turns the candidates of a saved scanner report offline into review-priority signals; "
            "they are leads to verify by hand, not findings.",
            _run_scanner_reports_signals, (report, tool, mapping, dedupe, _SIGNAL_LIMIT),
            ("scanner", "report", "signals", "review"), {"text": _EX_ZAP}, returns="signals"),
        _op(_IMPORTERS, "scanner_reports_detect", "Detect scanner report",
            "Reports offline which supported scanner wrote a saved report, from its structure only.",
            _run_scanner_reports_detect,
            (_text_param("Saved scanner report to classify."),),
            ("scanner", "report", "detect"), {"text": _EX_ZAP}),
        _op(_IMPORTERS, "proto_import", "Import proto definitions",
            "Parses Protocol Buffers definitions offline into a gRPC service inventory and, when a "
            "base URL is given, masked REST and gRPC-Web JSON request drafts; imports are never "
            "read and nothing is sent.",
            _run_proto_import,
            (Param("text", "text", max_chars=_TEXT_CAP,
                   description="One .proto file as text (use 'files' for several files instead)."),
             Param("files", "json",
                   description="JSON object mapping each file name (a label, never opened) to its .proto text."),
             _BASE_URL,
             Param("mode", "enum", default="auto", choices=_PROTO_MODES,
                   description="Drafts for unary methods: REST bindings, gRPC-Web JSON, or both."),
             _LIMIT, _OFFSET, _BODY_CHARS),
            ("proto", "grpc", "import", "requests"),
            {"text": _EX_PROTO, "base_url": "https://api.example.com"}),
        _op(_IMPORTERS, "proto_decode_message", "Decode protobuf message",
            "Decodes one protobuf message given as base64 or hex text (size capped) offline, with "
            "or without a schema; credential-shaped values are masked on a best-effort basis.",
            _run_proto_decode_message, (wire,) + _wire_params(),
            ("proto", "protobuf", "decode", "wire"),
            {"data": _EX_MESSAGE_B64, "schema": _EX_PROTO, "message_type": "shop.v1.Order"}),
        _op(_IMPORTERS, "proto_decode_frames", "Decode gRPC frames",
            "Splits a captured gRPC or gRPC-Web body given as base64 or hex text (size capped) "
            "offline into its frames and decodes each data frame; credential-shaped values are "
            "masked on a best-effort basis and raw payloads are not returned.",
            _run_proto_decode_frames,
            (wire,) + _wire_params() + (
                Param("decode", "boolean", default=True,
                      description="Decode the message of each data frame; false lists the frames only."),
                Param("limit", "integer", default=_DEFAULT_FRAMES,
                      description=f"Maximum frames returned (1 to {_MAX_FRAMES}).")),
            ("grpc", "protobuf", "frames", "decode"), {"data": _EX_FRAMES_B64}),
        _op(_IMPORTERS, "wsdl_import", "Import WSDL or WADL",
            "Parses a WSDL or WADL service description offline into masked SOAP or HTTP request "
            "drafts, with skipped entries and warnings; nothing is fetched or sent.",
            _run_wsdl_import,
            (description, service_format, _BASE_URL, _LIMIT, _OFFSET, _BODY_CHARS),
            ("wsdl", "wadl", "soap", "import", "requests"), {"text": _EX_WSDL}),
        _op(_IMPORTERS, "wsdl_inventory", "WSDL / WADL inventory",
            "Lists offline the operations a WSDL or WADL description declares, with every input "
            "field classified for manual testing; no request is returned or sent.",
            _run_wsdl_inventory, (description, service_format, _BASE_URL, _LIMIT, _OFFSET),
            ("wsdl", "wadl", "inventory", "endpoints"), {"text": _EX_WADL}),
        _op(_IMPORTERS, "wsdl_signals", "WSDL / WADL review signals",
            "Derives review-priority signals offline from what a WSDL or WADL description "
            "declares; they are candidates for manual review, not findings.",
            _run_wsdl_signals,
            (description, service_format,
             Param("source_url", "string", max_chars=_URL_CAP,
                   description="URL the description belongs to, for the host-mismatch hint; never fetched."),
             _SIGNAL_LIMIT),
            ("wsdl", "wadl", "signals", "review"), {"text": _EX_WSDL}, returns="signals"),
        _op(_REPORTKIT, "evidence_pack_build", "Build evidence pack",
            "Builds a redacted evidence pack offline in memory from the supplied items: manifest, "
            "preflight check list, Markdown index and, on request and below a size cap, the zip "
            "archive as base64 text; nothing is written to disk and nothing is submitted.",
            _run_evidence_pack_build,
            pack_params + (
                Param("include_archive", "boolean", default=False,
                      description=f"Also return the zip archive as base64 text when it is at most {_MAX_ARCHIVE_BYTES} bytes."),),
            ("evidence", "pack", "redact", "manifest"), dict(_EX_PACK)),
        _op(_REPORTKIT, "evidence_pack_preflight", "Evidence pack preflight",
            "Lists offline what to look at before an evidence pack built from the supplied items "
            "is attached to a report; checks are review priorities and nothing is written or "
            "submitted.",
            _run_evidence_pack_preflight, pack_params,
            ("evidence", "pack", "preflight", "review"), dict(_EX_PACK)),
        _op(_REPORTKIT, "evidence_pack_index", "Evidence index (Markdown)",
            "Renders offline the Markdown evidence index of a redacted pack built from the "
            "supplied items, for a report written and sent by hand; nothing is written or submitted.",
            _run_evidence_pack_index, pack_params,
            ("evidence", "pack", "markdown", "index"), dict(_EX_PACK), returns="text"),
        _op(_REPORTKIT, "evidence_pack_verify", "Verify evidence pack",
            "Checks offline every hash of an evidence pack archive given as base64 text (size "
            "capped) against its manifest, in memory; nothing is extracted to disk.",
            _run_evidence_pack_verify,
            (Param("archive_base64", "text", required=True, max_chars=_VERIFY_TEXT_CAP,
                   description=f"Zip archive of a pack as base64 text (at most {_MAX_VERIFY_BYTES} bytes decoded)."),),
            ("evidence", "pack", "verify", "hash"), {"archive_base64": _example_archive()}),
    ]
