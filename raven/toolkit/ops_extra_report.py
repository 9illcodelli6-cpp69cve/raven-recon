"""Toolkit operations for the policy reader, response assertions and request collections.

Group ``reportkit``: the program policy reader (``raven.reportkit.program_policy``).
Group ``reqlab``: declarative checks over a captured response
(``raven.reqlab.assertions``) and saved request collections
(``raven.reqlab.collection``).

Contract of every operation in this module:

* It only READS, CHECKS, MASKS and CAPS what the operator supplied.  Nothing is
  sent, fetched, stored or applied, no file is opened and the workspace scope is
  never changed.  Parameters are data, never paths; a folder is a path inside
  the supplied collection document.
* A scope proposal read from a policy text is a proposal for a person to
  confirm.  It is described, never built into a scope and never applied;
  ``ctx.scope`` is not even read there.  Exclusions are returned completely or
  no include rule is returned at all.
* Assertions are evaluated against response data passed as parameters.  The
  wrapper bounds the work first: the number of checks, the size of a body and
  how often pattern or analyzer checks may read it.  Outcomes are measurements.
  The parse and preset operations convert checks the operator wrote: their
  ``text`` is returned as written, expected values included, and says so.
* Collection documents are read with the module's strict reader and every
  result is produced with the module's redaction switched on; no parameter
  turns it off.  A variable with a credential-like name counts as secret even
  when the document says it is not.  When the module reports that not every
  secret value can be masked by value, the result is withheld.  A run plan is a
  description for review and says ``"sent": false``; its scope verdicts come
  from ``ctx.scope`` only, which is read and never built, widened or edited.
* On top of each module's own masking, returned strings that come from the
  supplied data go through ``raven.reportkit.export.redact_text`` (credential
  headers, bearer tokens, JWT-shaped strings, vendor-prefixed keys,
  ``name=value`` pairs with a sensitive name, URL userinfo) and lose a value
  that directly follows a word such as "password".  ``{{name}}`` references of
  a collection and marks of an earlier masking step are kept as they are.
* Masking is best effort.  A secret under an innocent name, in a URL path or in
  free text without a known shape is not detected, and a harmless value under a
  secret-looking name is hidden.
* Output is bounded: lists are paged or capped, long strings and bodies are
  cut, one result has a total size budget, and every cut is counted in
  ``output_cuts``.  An export is never cut; one that is too large is refused.
* Rules, questions, outcomes and plans are review aids for a human, never a
  verdict and never permission.

Workarounds for the wrapped modules (the modules themselves are not changed)
    * ``program_policy`` quotes a sentence such as "use the password <value>"
      and a ``session_token=<value>`` pair with the value in clear; the wrapper
      masks both.
    * ``collection.Entry.to_dict`` masks a URL by field name only, so the
      summary takes each URL from the fully redacted document instead.
    * ``collection.RunPlan.to_dict`` renders every step; the wrapper renders
      only the requested page and cuts each body.
    * A plan masks by value only the secrets of the chosen environment, so a
      secret of another environment pasted into a request would be shown; the
      wrapper masks the stored secret values of every environment.
    * ``collection`` honours a document that declares a variable such as
      ``password`` not secret and then shows its value; the wrapper flags it
      secret on its loaded copy.
    * ``assertions`` evaluates as many pattern and analyzer checks over a large
      body as it is given, which can take minutes; the wrapper refuses such a
      call up front.
"""
from __future__ import annotations

import json
import math
import re
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple
from urllib.parse import quote

from raven.analyzers.base import SEVERITIES, clip, redact
from raven.importers.base import SENSITIVE_HEADERS
from raven.reportkit import program_policy
from raven.reportkit.export import redact_text
from raven.reqlab import assertions, collection
from raven.reqlab.variables import looks_secret_name

from . import OpContext, Operation, Param, ToolkitError, to_jsonable

__all__ = ["operations"]

_REPORTKIT = "reportkit"
_REQLAB = "reqlab"

_LIST_ITEMS = 300                    # entries kept per list or mapping; the policy reader's own cap
_STRING_CHARS = 1_000                # characters kept per string
_KEY_CHARS = 200
_MAX_DEPTH = 12
_OUTPUT_BUDGET = 1_200_000           # serialized characters of one result, below the registry cap
_MASK_MARGIN = 256                   # extra characters scanned past a cut, so a split value is seen
_REDACT_CHARS = 2_000_000            # redact_text reads no more than this of one string
_MAX_REFERENCES = 2_000              # {{name}} references kept apart while one string is masked
_DEFAULT_LIMIT = 50
_MAX_LIMIT = 500
_MAX_OFFSET = 1_000_000

_POLICY_CAP = 2_000_000              # pasted policy; the reader says when it did not read all of it
_PLATFORM_CAP = 40
_SCOPE_ITEMS = 2_000                 # rules returned per list of a scope proposal
_RULE_CHARS = 300

_ASSERTION_TEXT_CAP = 100_000
_MAX_ASSERTIONS = 200                # checks evaluated in one call
_MAX_LISTED = 500                    # parsed checks returned in structured form
_EXPECTED_CHARS = 2_000              # characters kept per string of a structured check
_MAX_BODY_CHARS = 1_000_000
_MAX_URL_CHARS = 8_192
_MAX_HEADERS = 1_000
_MAX_RESPONSES = 50
_MAX_NAMES = 50                      # markers, header names or categories of one preset
_NAME_CHARS = 500
# Pattern and analyzer checks read a whole body each time and cost far more than a comparison.
_HEAVY_OPERATORS = frozenset({"matches", "no_error_text", "same_shape", "json_schema_lite"})
_HEAVY_WEIGHT = 40
_WORK_BUDGET = 160_000_000           # checks (weighted) times characters of response data

_COLLECTION_CAP = 2_000_000
_EXPORT_CAP = 1_800_000              # serialized characters of an export; larger ones are refused
_PATH_CAP = 2_000
_NAME_CAP = 200
_DEFAULT_BODY_CHARS = 2_000
_MAX_BODY_SHOWN = 100_000
_REQUEST_ITEMS = 200                 # headers, tags and similar entries kept per request
_REQUEST_CHARS = 4_000               # characters kept per URL, header value or label
_COVERAGE_PATHS = 200
_ENVIRONMENT_NAMES = 200             # variable names listed per environment
_MIN_KNOWN_CHARS = 4                 # shorter secret values are not masked by value
_COMPILED_KNOWN_CHARS = 128          # longer known values are replaced one by one, not compiled
# Start of the warning collection.plan_run puts on a step when its masking by value is incomplete.
_PARTIAL_WARNING = "not every secret value could be masked"

_REDACTED = "[redacted]"
_WITHHELD = "[withheld]"
_TOO_DEEP = "…[nested too deeply]"
_BUDGET_MARK = "…[output budget reached]"
_URL_KEYS = frozenset({"url", "raw", "uri", "endpoint", "location"})
# Keys of an outcome whose text comes from the operator's own check; the module masks it.
_DEFINITION_KEYS = frozenset({"description", "expected", "label", "target", "selector",
                              "operator", "severity", "outcome"})
# Keys of a collection document that the reader checks strictly; their values are not rewritten.
_DOCUMENT_KEYS = frozenset({"schema", "version", "id", "type", "status", "method", "created",
                            "updated", "source", "extractors"})
_POSTMAN_KEYS = frozenset({"schema", "method", "mode", "language", "type", "protocol"})
# Keys of a policy summary returned first, so a size budget never cuts them.
_POLICY_FIRST = ("platform", "truncated", "warnings", "conflicts", "questions", "checklist")

_REFERENCE = re.compile(r"(\{\{\s{0,8}\$?[A-Za-z_][A-Za-z0-9_.\-]{0,63}\s{0,8}\}\})")
# A mark an earlier masking step wrote; it is kept as it is instead of being masked again.
_MARK = re.compile(r"(\[redacted\]|%5[Bb]redacted%5[Dd])")
_REFERENCE_OR_MARK = re.compile(_REFERENCE.pattern[:-1] + "|" + _MARK.pattern[1:])
# A value right after the word, without "is", ":" or "=": it must hold a digit and a letter.
_SPOKEN_SECRET = re.compile(
    r"(?i)\b(pass(?:word|wd|phrase|code)|pwd|secret|token|api[_ \-]?key)(\s{1,3})"
    r"(?=[^\s,;&\"'<>`]{0,255}[0-9])(?=[^\s,;&\"'<>`]{0,255}[A-Za-z])([^\s,;&\"'<>`]{6,256})")
_OPAQUE_RUN = re.compile(r"(?=[A-Za-z0-9_+/=~\-]{0,511}[0-9])[A-Za-z0-9_+/=~\-]{20,512}")

_POLICY_NOTE = ("Read offline from the pasted text by keyword rules; nothing was fetched, saved, "
                "sent or applied. The policy page itself always wins: 'unclear' and "
                "'not-mentioned' are not permission.")
_PROPOSAL_NOTE = ("This is a proposal for a person to confirm against the program page. Nothing "
                  "was applied or saved, and the workspace scope was not read or changed.")
_ASSERT_NOTE = ("Evaluated offline against the supplied response data; nothing was sent or fetched "
                "again. Outcomes are measurements for review, not a verdict. Shown values are "
                "clipped and masked on a best-effort basis.")
_DEFINITION_NOTE = ("Converted offline; nothing was evaluated or sent. 'text' holds the checks as "
                    "written, expected values included, so keep credentials out of them; the "
                    "structured entries are masked for display.")
_COLLECTION_NOTE = ("Read offline from the supplied document; nothing was sent, stored or applied "
                    "and the workspace scope was not changed. Secrets are masked by name, by known "
                    "value and by shape on a best-effort basis; 'secret_by_name' lists variables "
                    "the document calls not secret that are masked here because of their name. "
                    "Read the result before sharing it.")
_PARTIAL = ("the result was withheld: the collection holds more secret values, or larger ones, "
            "than can be masked wherever they are repeated; remove environments or secrets that "
            "are not needed and try again")
_PLAN_NOTE = ("Review only: this plan is a description and nothing was sent. Scope verdicts come "
              "from the active workspace scope; whatever sends a request later must check scope "
              "again on what it really sends.")


# --------------------------------------------------------------------------- bounding and masking

class _Known:
    """Secret values of a collection, masked wherever one of them is repeated.

    The collection module does this for a document; a rendered plan only knows the values
    of the chosen environment, so the wrapper repeats the step with every stored secret.
    """

    __slots__ = ("pattern", "long", "longest")

    def __init__(self, values: Iterable[Any]) -> None:
        short: set = set()
        lengthy: set = set()
        for value in values:
            if (not isinstance(value, str) or len(value) < _MIN_KNOWN_CHARS or value in _REDACTED
                    or "{{" in value):
                continue
            for form in (value, quote(value.encode("utf-8", "replace"), safe="-._~"),
                         json.dumps(value, ensure_ascii=False)[1:-1]):
                (lengthy if len(form) > _COMPILED_KNOWN_CHARS else short).add(form)
        ordered = sorted(short, key=lambda item: (-len(item), item))
        self.pattern = re.compile("|".join(re.escape(item) for item in ordered)) if ordered else None
        self.long = tuple(sorted(lengthy, key=lambda item: (-len(item), item)))
        self.longest = max((len(item) for item in self.long), default=0)

    def mask(self, text: str) -> Tuple[str, int]:
        count = 0
        for needle in self.long:
            if len(needle) <= len(text) and needle in text:
                count += text.count(needle)
                text = text.replace(needle, _REDACTED)
        if self.pattern is not None:
            text, found = self.pattern.subn(_REDACTED, text)
            count += found
        return text, count


class _Cuts:
    """Size budget of one result, with counts of what was cut and what was masked."""

    __slots__ = ("items", "strings", "masked", "left", "references", "known")

    def __init__(self, budget: int = _OUTPUT_BUDGET, *, references: bool = False,
                 known: Optional[_Known] = None) -> None:
        self.items = 0
        self.strings = 0
        self.masked = 0
        self.left = budget
        self.references = references    # keep {{name}} references of a request template
        self.known = known              # secret values to mask wherever they are repeated

    def window(self, value: str, chars: int) -> str:
        """The part of ``value`` that is read to show ``chars`` of it: a value cut in two is seen."""
        return value[:chars * 2 + _MASK_MARGIN + (self.known.longest if self.known else 0)]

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

    def _shapes(self, text: str, url: bool) -> str:
        if len(text) < 4:
            return text
        try:
            masked, count = redact_text(text, url=url)
        except Exception:            # never return a value the redactor could not read
            self.masked += 1
            return _WITHHELD
        if count:
            self.masked += count
            text = masked
        # A value right after a word such as "password", which no name=value rule sees.
        text, count = _SPOKEN_SECRET.subn(
            lambda match: match.group(1) + match.group(2) + (redact(match.group(3), 0) or _REDACTED),
            text)
        self.masked += count
        return text

    def mask(self, text: str, url: bool = False) -> str:
        """Known secret values and credential-shaped content of one string masked."""
        if self.known is not None:
            text, count = self.known.mask(text)
            self.masked += count
        keep = None
        if self.references and "{{" in text:
            keep = _REFERENCE_OR_MARK
        elif "redacted" in text:
            keep = _MARK
        if keep is not None:
            pieces = keep.split(text)
            if 1 < len(pieces) <= 2 * _MAX_REFERENCES + 1:
                # Literal text is masked piece by piece, so a reference or an earlier mark is
                # never read as a value and rewritten.
                return "".join(piece if index % 2 else self._shapes(piece, url)
                               for index, piece in enumerate(pieces))
        return self._shapes(text, url)

    def text(self, value: str, chars: int, *, url: bool = False, mask: bool = True) -> str:
        """Masked, cut and budgeted copy of one string."""
        window = self.window(value, chars)
        if mask:
            window = self.mask(window, url)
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
            depth: int = 0, url: bool = False, mask: bool = True,
            plain: frozenset = frozenset()) -> Any:
    """Bounded copy of JSON-safe data: strings, lists and mappings are cut and counted.

    Strings are masked unless ``mask`` is false or they sit under a key listed in ``plain``.
    """
    if isinstance(value, str):
        return cuts.text(value, chars, url=url, mask=mask)
    if value is None or isinstance(value, (bool, int, float)):
        return _number(value, cuts)
    if depth >= _MAX_DEPTH:
        cuts.items += 1
        return _TOO_DEEP
    cuts.left -= 2                       # the brackets of this container
    if isinstance(value, Mapping):
        out: Dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= items or cuts.left <= 0:
                cuts.items += len(value) - index
                break
            name = str(key)[:_KEY_CHARS]
            cuts.spend(name)
            cuts.left -= 4               # the separators after the key and after the value
            out[name] = _shrink(item, cuts, items=items, chars=chars, depth=depth + 1,
                                url=name.lower() in _URL_KEYS,
                                mask=mask and name not in plain, plain=plain)
        return out
    if isinstance(value, (list, tuple)):
        kept: List[Any] = []
        for index, item in enumerate(value):
            if index >= items or cuts.left <= 0:
                cuts.items += len(value) - index
                break
            cuts.left -= 2
            kept.append(_shrink(item, cuts, items=items, chars=chars, depth=depth + 1, url=url,
                                mask=mask, plain=plain))
        return kept
    return cuts.text(str(value)[:chars], chars, mask=mask)


def _bounded(value: Any, cuts: _Cuts, **limits: Any) -> Any:
    return _shrink(to_jsonable(value), cuts, **limits)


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


def _mask_tree(value: Any, cuts: _Cuts, plain: frozenset, key: str = "") -> Any:
    """Copy of a document with its strings masked and nothing cut (for an export)."""
    if isinstance(value, str):
        if len(value) > _REDACT_CHARS:
            cuts.masked += 1
            return _WITHHELD
        return cuts.mask(value, url=key in _URL_KEYS)
    if isinstance(value, dict):
        return {name: item if name in plain else _mask_tree(item, cuts, plain, name)
                for name, item in value.items()}
    if isinstance(value, list):
        return [_mask_tree(item, cuts, plain, key) for item in value]
    return value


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


def _names(params: Mapping[str, Any], name: str) -> Optional[List[str]]:
    """A short list of short texts, or ``None`` when the parameter was not given."""
    values = params.get(name)
    if values is None:
        return None
    if not isinstance(values, list) or not values or len(values) > _MAX_NAMES:
        raise ToolkitError(f"parameter {name!r} must hold 1 to {_MAX_NAMES} entries")
    for value in values:
        if not isinstance(value, str) or not value.strip() or len(value) > _NAME_CHARS:
            raise ToolkitError(f"parameter {name!r}: each entry is text of at most {_NAME_CHARS} characters")
    return list(values)


def _safe_message(error: Any) -> str:
    """An error of a wrapped module as one short line, without a credential-shaped fragment."""
    text = clip(str(error), 240)
    try:
        text = redact_text(text)[0]
    except Exception:
        return "the input was rejected"
    return _OPAQUE_RUN.sub(lambda match: redact(match.group(0), 0), text)


def _call(func: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Run a wrapped function; its documented rejections become short ``invalid_input`` messages."""
    try:
        return func(*args, **kwargs)
    except ToolkitError:
        raise
    except ValueError as exc:            # AssertionSpecError, CollectionError and their subclasses
        raise ToolkitError(_safe_message(exc) or "the input was rejected") from None


_LIMIT = Param("limit", "integer", default=_DEFAULT_LIMIT,
               description=f"Maximum entries returned per list (1 to {_MAX_LIMIT}).")
_OFFSET = Param("offset", "integer", default=0,
                description="Entries to skip before the returned page (for paging).")


# --------------------------------------------------------------------------- program_policy

def _policy(params: Mapping[str, Any], name: str = "text") -> Any:
    return _call(program_policy.parse_policy, _document(params, name),
                 platform=_optional_text(params, "platform"))


def _asset_counts(policy: Any) -> Dict[str, int]:
    return {"in_scope": len(policy.in_scope_assets),
            "out_of_scope": len(policy.out_of_scope_assets),
            "unclear": len(policy.unclear_assets)}


def _run_program_policy_parse(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    policy = _policy(params)
    summary = to_jsonable(policy.to_dict())
    cuts = _Cuts()
    payload: Dict[str, Any] = {}
    # The parts a reader acts on first, so a size budget can only ever cut the long lists.
    for key in _POLICY_FIRST + tuple(name for name in summary if name not in _POLICY_FIRST):
        if key in summary:
            payload[key] = _shrink(summary[key], cuts)
    payload["assets"] = _asset_counts(policy)
    payload["applied"] = False
    return _finish(payload, cuts, _POLICY_NOTE)


def _run_program_policy_scope_proposal(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    # ctx.scope is deliberately not read here: the proposal is described for a person,
    # never compared with, built into or applied to a scope.
    policy = _policy(params)
    proposal = policy.to_scope_proposal()
    described = to_jsonable(proposal.to_dict())
    cuts = _Cuts()
    include = [str(rule)[:_RULE_CHARS] for rule in list(proposal.include)[:_SCOPE_ITEMS]]
    exclude = [str(rule)[:_RULE_CHARS] for rule in list(proposal.exclude)[:_SCOPE_ITEMS]]
    warnings: List[str] = []
    if len(proposal.exclude) > len(exclude) or len(proposal.include) > len(include):
        # An include rule without every exclusion next to it would read wider than the text.
        include = []
        warnings.append(f"The proposal holds more than {_SCOPE_ITEMS} rules in one list, so no "
                        "include rule is returned here. Take the scope from the program page by hand.")
    for rule in include + exclude:
        cuts.spend(rule)
    shown: Dict[str, Any] = {"source": cuts.text(str(described.get("source", "")), _KEY_CHARS),
                             "include": include, "exclude": exclude}
    for key, value in described.items():
        if key not in shown:
            shown[key] = _shrink(value, cuts)
    shown["can_build_scope"] = bool(include)
    shown["needs_review"] = True
    shown["warnings"] = warnings + list(shown.get("warnings") or [])
    payload: Dict[str, Any] = {
        "status": "proposal",
        "applied": False,
        "needs_confirmation": True,
        "proposal": shown,
        "policy": {
            "platform": policy.platform,
            "truncated": bool(policy.truncated),
            "assets": _asset_counts(policy),
            "warnings": _bounded(policy.warnings, cuts),
        },
    }
    return _finish(payload, cuts, _PROPOSAL_NOTE)


def _run_program_policy_checklist(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    policy = _policy(params)
    cuts = _Cuts()
    payload: Dict[str, Any] = {
        "platform": policy.platform,
        "truncated": bool(policy.truncated),
        "assets": _asset_counts(policy),
        "rate_limit_status": policy.rate_limit_status,
        "max_requests_per_second": policy.max_requests_per_second,
        "automation_allowed": policy.automation_allowed,
        "checklist": _bounded(policy.checklist(), cuts),
        "questions": _bounded(policy.questions(), cuts),
        "conflicts": _bounded(policy.conflicts(), cuts),
        "warnings": _bounded(policy.warnings, cuts),
        "unclear_means": program_policy.ASK_PROGRAM,
        "applied": False,
    }
    return _finish(payload, cuts, _POLICY_NOTE)


def _run_program_policy_diff(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    old, new = _document(params, "old"), _document(params, "new")
    result = to_jsonable(_call(program_policy.diff_policies, old, new))
    cuts = _Cuts()
    own_note = str(result.pop("note", "") or "")[:_STRING_CHARS]
    payload = _shrink(result, cuts)
    payload["applied"] = False
    return _finish(payload, cuts, (own_note + " " + _POLICY_NOTE).strip())


# --------------------------------------------------------------------------- assertions

_PRESETS: Tuple[str, ...] = tuple(sorted(assertions.PRESETS))
_SEVERITY_CHOICES: Tuple[str, ...] = ("default",) + tuple(SEVERITIES)
# Parameters each preset takes, beside its name and the severity.
_PRESET_PARAMS: Dict[str, Tuple[str, ...]] = {
    "access-denied": ("markers", "statuses", "ignore_case"),
    "no-server-error": (),
    "no-stack-trace": ("categories",),
    "security-headers-present": ("header_names",),
    "not-cached": ("header_names",),
    "json-shape-unchanged": ("selector",),
}
_RESPONSE_KEYS = ("status", "headers", "body", "elapsed_ms", "url")


def _parsed(params: Mapping[str, Any]) -> List[Any]:
    """The checks of the ``assertions`` parameter, at least one and no more than the cap."""
    items = _call(assertions.parse_assertions, _document(params, "assertions"))
    if not items:
        raise ToolkitError("parameter 'assertions' holds no check (only blank lines or comments)")
    if len(items) > _MAX_ASSERTIONS:
        raise ToolkitError(f"more than {_MAX_ASSERTIONS} checks in one call", "too_large")
    return items


def _header_pairs(headers: Any, label: str) -> List[List[str]]:
    if headers is None:
        return []
    if isinstance(headers, Mapping):
        headers = list(headers.items())
    if not isinstance(headers, (list, tuple)):
        raise ToolkitError(f"{label}: headers must be an object or a list of [name, value] pairs")
    if len(headers) > _MAX_HEADERS:
        raise ToolkitError(f"{label}: more than {_MAX_HEADERS} headers", "too_large")
    pairs: List[List[str]] = []
    for item in headers:
        if not (isinstance(item, (list, tuple)) and len(item) == 2
                and all(isinstance(part, (str, int, float)) and not isinstance(part, bool)
                        for part in item)):
            raise ToolkitError(f"{label}: headers must be an object or a list of [name, value] pairs")
        pairs.append([str(item[0]), str(item[1])])
    return pairs


def _capture(status: Any, headers: Any, body: Any, elapsed_ms: Any, url: Any,
             label: str) -> Dict[str, Any]:
    """One captured response as the mapping ``assertions.evaluate`` reads, checked and bounded."""
    if status is not None and (isinstance(status, bool) or not isinstance(status, int)
                               or not 100 <= status <= 999):
        raise ToolkitError(f"{label}: status must be an integer from 100 to 999")
    if body is not None and not isinstance(body, str):
        raise ToolkitError(f"{label}: body must be text")
    if body is not None and len(body) > _MAX_BODY_CHARS:
        raise ToolkitError(f"{label}: body is longer than {_MAX_BODY_CHARS} characters", "too_large")
    if elapsed_ms is not None and (isinstance(elapsed_ms, bool)
                                   or not isinstance(elapsed_ms, (int, float))
                                   or not math.isfinite(elapsed_ms) or elapsed_ms < 0):
        raise ToolkitError(f"{label}: elapsed_ms must be a number that is not negative")
    if url is not None and (not isinstance(url, str) or len(url) > _MAX_URL_CHARS):
        raise ToolkitError(f"{label}: url must be text of at most {_MAX_URL_CHARS} characters")
    return {"status": status, "headers": _header_pairs(headers, label), "body": body,
            "elapsed_ms": elapsed_ms, "url": url}


def _capture_from(value: Any, label: str) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise ToolkitError(f"{label} must be a JSON object with status, headers, body, elapsed_ms and url")
    unknown = sorted(str(key) for key in value if key not in _RESPONSE_KEYS)
    if unknown:
        raise ToolkitError(f"{label}: unknown key {clip(unknown[0], 40)!r}; keys are "
                           + ", ".join(_RESPONSE_KEYS))
    return _capture(value.get("status"), value.get("headers"), value.get("body"),
                    value.get("elapsed_ms"), value.get("url"), label)


def _baseline(params: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    value = params.get("baseline")
    return None if value is None else _capture_from(value, "baseline")


def _capture_size(capture: Mapping[str, Any]) -> int:
    return (len(capture.get("body") or "") + len(capture.get("url") or "")
            + sum(len(name) + len(value) for name, value in capture["headers"]))


def _check_work(items: List[Any], captures: List[Dict[str, Any]],
                baseline: Optional[Dict[str, Any]]) -> None:
    """Refuse a call whose checks would read the response data too many times."""
    heavy = sum(1 for item in items if item.operator in _HEAVY_OPERATORS)
    size = sum(_capture_size(capture) for capture in captures)
    if baseline is not None:
        size += _capture_size(baseline) * len(captures)
    if (heavy * _HEAVY_WEIGHT + len(items) - heavy) * size > _WORK_BUDGET:
        raise ToolkitError(
            f"these checks would read the response data too often ({heavy} pattern or analyzer "
            f"checks and {len(items) - heavy} others over {size} characters); use fewer checks, "
            "fewer responses or a smaller body", "too_large")


def _outcomes(outcomes: Any, cuts: _Cuts) -> List[Any]:
    listed = [item for item in outcomes if isinstance(item, dict)]
    return _page(listed, cuts, lambda item: _shrink(item, cuts, plain=_DEFINITION_KEYS))


def _report(report: Any, cuts: _Cuts, *, failures_only: bool = False) -> Dict[str, Any]:
    data = to_jsonable(report.to_dict())
    outcomes = data.get("outcomes") or []
    if failures_only:
        outcomes = [item for item in outcomes
                    if isinstance(item, dict) and item.get("outcome") != "pass"]
    shown: Dict[str, Any] = {
        "passed": bool(data.get("passed")),
        "counts": _shrink(data.get("counts"), cuts),
        "worst_severity": str(data.get("worst_severity") or ""),
        "url": cuts.text(str(data.get("url") or ""), _REQUEST_CHARS, url=True),
        "status": data.get("status"),
    }
    shown["not_passed" if failures_only else "outcomes"] = _outcomes(outcomes, cuts)
    shown["notes"] = _shrink(data.get("notes") or [], cuts)
    return shown


def _run_assertions_evaluate(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    items = _parsed(params)
    capture = _capture(params.get("status"), params.get("headers"), params.get("body"),
                       params.get("elapsed_ms"), params.get("url"), "response")
    baseline = _baseline(params)
    _check_work(items, [capture], baseline)
    report = _call(assertions.evaluate, items, capture, baseline=baseline)
    cuts = _Cuts()
    payload = _report(report, cuts)
    payload["sent"] = False
    return _finish(payload, cuts, _ASSERT_NOTE)


def _run_assertions_retest(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    items = _parsed(params)
    responses = params.get("responses")
    if not isinstance(responses, list) or not responses:
        raise ToolkitError("parameter 'responses' must be a JSON array of captured responses")
    if len(responses) > _MAX_RESPONSES:
        raise ToolkitError(f"more than {_MAX_RESPONSES} responses in one call", "too_large")
    captures = [_capture_from(entry, f"responses[{index}]") for index, entry in enumerate(responses)]
    baseline = _baseline(params)
    _check_work(items, captures, baseline)
    reports = _call(assertions.evaluate_many, items, captures, baseline=baseline)
    summary = to_jsonable(_call(assertions.summarize, reports))
    cuts = _Cuts()
    payload: Dict[str, Any] = {
        "summary": _shrink(summary, cuts, plain=_DEFINITION_KEYS),
        "reports": _page(list(reports), cuts, lambda report: _report(report, cuts, failures_only=True)),
        "sent": False,
    }
    return _finish(payload, cuts, _ASSERT_NOTE)


def _definitions(items: List[Any], cuts: _Cuts) -> Dict[str, Any]:
    """Checks in both forms: the canonical text (whole, as written) and structured entries
    (bounded, with credential-shaped values masked for display)."""
    text = _call(assertions.format_assertions, items)
    cuts.spend(text)
    listed = _page(items[:_MAX_LISTED], cuts,
                   lambda item: _shrink(to_jsonable(item.to_dict()), cuts, chars=_EXPECTED_CHARS))
    return {
        "count": len(items),
        "text": text,
        "assertions": listed,
        "omitted": max(0, len(items) - len(listed)),
        "needs_baseline": any(item.operator in ("same_as", "same_shape") for item in items),
        "evaluated": False,
    }


def _run_assertions_parse(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    items = _call(assertions.parse_assertions, _document(params, "assertions"))
    cuts = _Cuts()
    return _finish(_definitions(items, cuts), cuts, _DEFINITION_NOTE)


def _statuses(params: Mapping[str, Any]) -> Optional[List[int]]:
    values = _names(params, "statuses")
    if values is None:
        return None
    codes: List[int] = []
    for value in values:
        text = value.strip()
        if not (text.isascii() and text.isdigit() and len(text) == 3 and text[0] != "0"):
            raise ToolkitError("parameter 'statuses' must hold HTTP status codes such as 403")
        codes.append(int(text))
    return codes


def _run_assertions_preset(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    name = str(params.get("name") or "")
    if name not in _PRESET_PARAMS:
        raise ToolkitError("parameter 'name' must be one of: " + ", ".join(_PRESETS))
    allowed = _PRESET_PARAMS[name]
    for other in ("markers", "statuses", "header_names", "categories", "selector"):
        if other not in allowed and params.get(other) is not None:
            raise ToolkitError(f"parameter {other!r} is not used by the preset {name!r}")
    if "ignore_case" not in allowed and params.get("ignore_case"):
        raise ToolkitError(f"parameter 'ignore_case' is not used by the preset {name!r}")
    args: List[Any] = []
    kwargs: Dict[str, Any] = {}
    severity = str(params.get("severity") or "default")
    if severity != "default":
        kwargs["severity"] = severity
    if name == "access-denied":
        markers = _names(params, "markers")
        if markers is None:
            raise ToolkitError("the preset 'access-denied' needs 'markers'", "missing_parameter")
        args.append(markers)
        statuses = _statuses(params)
        if statuses is not None:
            kwargs["statuses"] = statuses
        kwargs["ignore_case"] = bool(params.get("ignore_case"))
    elif name == "security-headers-present":
        headers = _names(params, "header_names")
        if headers is None:
            raise ToolkitError("the preset 'security-headers-present' needs 'header_names'",
                               "missing_parameter")
        args.append(headers)
    elif name == "not-cached":
        headers = _names(params, "header_names")
        if headers is not None:
            kwargs["hit_headers"] = headers
    elif name == "no-stack-trace":
        categories = _names(params, "categories")
        if categories is not None:
            kwargs["categories"] = categories
    elif name == "json-shape-unchanged":
        selector = _optional_text(params, "selector")
        if selector is not None:
            args.append(selector)
    items = _call(assertions.preset, name, *args, **kwargs)
    cuts = _Cuts()
    payload: Dict[str, Any] = {"preset": name}
    payload.update(_definitions(items, cuts))
    return _finish(payload, cuts, _DEFINITION_NOTE)


# --------------------------------------------------------------------------- collection

_EXPORT_FORMATS: Tuple[str, ...] = ("raven", "postman")


def _collection(params: Mapping[str, Any],
                name: str = "text") -> Tuple[Any, Dict[str, Any], List[str], List[str]]:
    """The supplied document as a collection, its redacted document, its secret values and
    the names of the variables that count as secret by name only.

    A document may declare a variable such as ``password`` not secret.  For anything this
    module returns it is flagged secret on the loaded copy, so the module's own redaction
    masks its value wherever it is repeated.  The supplied text itself is never changed.
    The redacted document is the module's own, written with redaction on; a collection
    whose secret values cannot all be masked by value is refused.
    """
    saved = _call(collection.from_json, _document(params, name))
    scopes = list(saved.environments.environments.values()) + [saved.root.variables]
    scopes += [entry.item.variables for entry in _call(saved.walk, "") if entry.kind == "folder"]
    secrets: List[str] = []
    by_name: set = set()
    for values in scopes:
        for variable in sorted(values.public):
            if looks_secret_name(variable):
                values.mark_secret(variable)
                by_name.add(variable)
        secrets.extend(str(value) for variable, value in values.items() if values.is_secret(variable))
    document = json.loads(_call(collection.to_json, saved, redact=True))
    if (not isinstance(document, dict) or document.get("redacted") is not True
            or not isinstance(document.get("collection"), dict)):
        raise ToolkitError("the collection could not be redacted", "operation_failed")
    if document.get("redaction_partial") or document.get("contains_secrets"):
        raise ToolkitError(_PARTIAL, "too_large")
    return saved, document, secrets, sorted(by_name)[:_ENVIRONMENT_NAMES]


def _folder(params: Mapping[str, Any]) -> str:
    return _optional_text(params, "folder") or ""


def _masked_urls(folder: Any, out: Dict[str, str], depth: int = 0) -> None:
    """Request id to URL, read from the redacted document (masked by name and by known value)."""
    if not isinstance(folder, dict) or depth > collection.MAX_FOLDER_DEPTH + 1:
        return
    for item in folder.get("items") or ():
        if not isinstance(item, dict):
            continue
        if item.get("type") == "folder":
            _masked_urls(item, out, depth + 1)
        elif isinstance(item.get("request"), dict) and isinstance(item.get("id"), str):
            out[item["id"]] = str(item["request"].get("url") or "")


def _variable_names(values: Any, cuts: _Cuts) -> Dict[str, Any]:
    """Names of one variable set and which of them are secret; a value is never returned."""
    names = sorted(set(values) | set(values.secrets))
    return {
        "variables": len(names),
        "names": _shrink(names, cuts, items=_ENVIRONMENT_NAMES, mask=False),
        "secret": _shrink(values.secret_names(), cuts, items=_ENVIRONMENT_NAMES, mask=False),
        "unset_secrets": _shrink(values.missing(), cuts, items=_ENVIRONMENT_NAMES, mask=False),
    }


def _run_collection_summary(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    offset, limit = _paging(params)
    saved, document, secrets, by_name = _collection(params)
    folder = _folder(params)
    entries = _call(saved.walk, folder)
    coverage = _call(saved.coverage, folder)
    body = document["collection"]
    urls: Dict[str, str] = {}
    _masked_urls(body.get("root"), urls)
    cuts = _Cuts(references=True, known=_Known(secrets))

    def render(entry: Any) -> Dict[str, Any]:
        shown = entry.to_dict(True)
        if entry.kind == "request":
            # Without a redacted URL nothing is shown: the row's own URL is masked by name only.
            shown["url"] = urls.get(entry.item.id, _WITHHELD)
        return _shrink(to_jsonable(shown), cuts, items=_REQUEST_ITEMS, chars=_REQUEST_CHARS)

    environments = []
    for name, values in list(saved.environments.environments.items())[:collection.MAX_ENVIRONMENTS]:
        described: Dict[str, Any] = {"name": cuts.text(str(name), _NAME_CAP)}
        described.update(_variable_names(values, cuts))
        environments.append(described)
    page = _page(entries[offset:offset + limit], cuts, render)
    payload: Dict[str, Any] = {
        "id": cuts.text(str(body.get("id") or ""), _NAME_CAP),
        "name": cuts.text(str(body.get("name") or ""), _NAME_CAP),
        "description": cuts.text(str(body.get("description") or ""), _STRING_CHARS),
        "created": str(body.get("created") or "")[:64],
        "updated": str(body.get("updated") or "")[:64],
        "format_version": str(document.get("version") or "")[:16],
        "folder": cuts.text(collection.join_path(collection.split_path(folder)), _REQUEST_CHARS),
        "counts": {"requests": sum(1 for entry in entries if entry.kind == "request"),
                   "folders": sum(1 for entry in entries if entry.kind == "folder"),
                   "environments": len(saved.environments)},
        "environments": environments,
        "root_variables": _variable_names(saved.root.variables, cuts),
        "coverage": _bounded(coverage.to_dict(limit=_COVERAGE_PATHS), cuts),
        "page": _page_info(offset, limit, len(page), len(entries)),
        "entries": page,
        "secret_by_name": by_name,
        "sent": False,
    }
    return _finish(payload, cuts, _COLLECTION_NOTE)


def _run_collection_export(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    saved, document, secrets, by_name = _collection(params)
    cuts = _Cuts(references=True, known=_Known(secrets))
    export_format = str(params.get("format") or "raven")
    loads_back: Optional[bool] = None
    if export_format == "postman":
        exported = to_jsonable(_call(collection.to_postman, saved, redact=True))
        text = json.dumps(_mask_tree(exported, cuts, _POSTMAN_KEYS), ensure_ascii=False,
                          separators=(",", ":"))
    else:
        text = json.dumps(_mask_tree(document, cuts, _DOCUMENT_KEYS), ensure_ascii=True,
                          sort_keys=True, separators=(",", ":"))
        try:
            collection.from_json(text)
            loads_back = True
        except ValueError:
            # A masked name or tag no longer fits the reader's rules; the text is still JSON.
            loads_back = False
    if len(json.dumps(text, ensure_ascii=False)) > _EXPORT_CAP:
        raise ToolkitError(f"the export is larger than {_EXPORT_CAP} characters; export a "
                           "smaller collection", "too_large")
    payload: Dict[str, Any] = {
        "format": export_format,
        "media_type": "application/json",
        "masked": True,
        "text": text,
        "chars": len(text),
        "requests": len(saved.requests()),
        "loads_back": loads_back,
        "secret_by_name": by_name,
        "sent": False,
    }
    return _finish(payload, cuts, _COLLECTION_NOTE)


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
        text = str(value)
        if (name.lower() in SENSITIVE_HEADERS or looks_secret_name(name)) and text != _REDACTED \
                and not _REFERENCE.search(text):
            # A resolved credential the module left in clear; an unresolved reference is kept.
            cuts.masked += 1
            out[name] = cuts.fit(_REDACTED)
        else:
            out[name] = cuts.text(text, _REQUEST_CHARS)
    return out


def _display_body(body: Any, body_chars: int, shown: Dict[str, Any], cuts: _Cuts) -> None:
    if not isinstance(body, str):
        shown["body"] = None
        return
    window = cuts.mask(cuts.window(body, body_chars))
    if len(body) > body_chars:
        cuts.strings += 1
        shown["body"] = cuts.fit(window[:body_chars])
        shown["body_truncated"] = True
        shown["body_chars"] = len(body)
    else:
        shown["body"] = cuts.fit(window)


def _run_collection_plan(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    offset, limit = _paging(params)
    body_chars = _int_in(params, "max_body_chars", 0, _MAX_BODY_SHOWN)
    saved, _, secrets, by_name = _collection(params)
    kwargs: Dict[str, Any] = {"scope": ctx.scope}     # read only: it labels each rendered URL
    if ctx.now is not None:
        kwargs["now"] = ctx.now
    plan = _call(saved.plan_run, _folder(params), _optional_text(params, "environment"), **kwargs)
    steps = list(plan.steps)
    if any(str(warning).startswith(_PARTIAL_WARNING)
           for step in steps for warning in (step.resolved.warnings or ())):
        # The module could not collect every rendered secret value, so nothing is shown.
        raise ToolkitError(_PARTIAL, "too_large")
    cuts = _Cuts(references=True, known=_Known(secrets))

    def render(step: Any) -> Dict[str, Any]:
        shown: Dict[str, Any] = {}
        for key, value in to_jsonable(step.to_dict(True)).items():
            if key == "headers":
                shown["headers"] = _display_headers(value, cuts)
            elif key == "url":
                shown["url"] = cuts.text(str(value or ""), _REQUEST_CHARS, url=True)
            elif key == "body":
                _display_body(value, body_chars, shown, cuts)
            else:
                shown[str(key)[:_KEY_CHARS]] = _shrink(value, cuts, items=_REQUEST_ITEMS,
                                                      chars=_REQUEST_CHARS)
        shown["sent"] = False
        return shown

    page = _page(steps[offset:offset + limit], cuts, render)
    payload: Dict[str, Any] = {
        "dry_run": True,
        "sent": False,
        "folder": cuts.text(str(plan.folder), _REQUEST_CHARS),
        "environment": cuts.text(str(plan.environment), _NAME_CAP),
        "scope_checked": ctx.scope is not None,
        "truncated": bool(plan.truncated),
        "counts": _bounded(plan.counts(), cuts),
        "page": _page_info(offset, limit, len(page), len(steps)),
        "steps": page,
        "secret_by_name": by_name,
    }
    return _finish(payload, cuts, _PLAN_NOTE + " " + _COLLECTION_NOTE)


def _run_collection_diff(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    limit = _int_in(params, "limit", 1, _MAX_LIMIT)
    old, _, old_secrets, old_names = _collection(params, "old")
    new, _, new_secrets, new_names = _collection(params, "new")
    result = _call(old.diff, new)
    data = to_jsonable(result.to_dict(True))
    if data.get("redaction_partial"):
        raise ToolkitError(_PARTIAL, "too_large")
    cuts = _Cuts(references=True, known=_Known(old_secrets + new_secrets))
    payload: Dict[str, Any] = {"same": bool(result.same), "unchanged": int(result.unchanged)}
    counts: Dict[str, int] = {}
    omitted: Dict[str, int] = {}
    for key in ("added", "removed", "changed"):
        entries = [entry for entry in data.get(key) or [] if isinstance(entry, dict)]
        counts[key] = len(entries)
        shown = _page(entries[:limit], cuts,
                      lambda entry: _shrink(entry, cuts, items=_REQUEST_ITEMS, chars=_REQUEST_CHARS))
        payload[key] = shown
        omitted[key] = len(entries) - len(shown)
    payload["counts"] = counts
    payload["omitted"] = omitted
    payload["secret_by_name"] = sorted(set(old_names) | set(new_names))[:_ENVIRONMENT_NAMES]
    payload["sent"] = False
    return _finish(payload, cuts, _COLLECTION_NOTE)


# --------------------------------------------------------------------------- examples

_EX_POLICY = (
    "# Example Corp bug bounty\n"
    "\n"
    "## Scope\n"
    "- *.example.com\n"
    "- api.example.com\n"
    "\n"
    "## Out of scope\n"
    "- blog.example.com\n"
    "\n"
    "## Rules\n"
    "Do not exceed 5 requests per second.\n"
    "Denial of service attacks are prohibited.\n"
    "Add the header X-Bug-Bounty: yourhandle to every request.\n"
    "Only test against accounts you own.\n"
    "\n"
    "## Rewards\n"
    "| Severity | Reward |\n"
    "| --- | --- |\n"
    "| Critical | $5,000 |\n"
    "| Low | $100 |\n"
    "\n"
    "## Disclosure\n"
    "Do not disclose any issue without our written consent.\n"
)
_EX_POLICY_NEW = _EX_POLICY.replace("5 requests", "2 requests").replace(
    "- blog.example.com\n", "- blog.example.com\n- status.example.com\n")

_EX_ASSERTIONS = (
    "# the other account must not see invoice 4711\n"
    "status in [401, 403, 404]\n"
    "header content-type contains json\n"
    'body not contains "invoice 4711" @severity high\n'
    'json $.error == "forbidden"\n'
    "time_ms < 2000\n"
)
_EX_RESPONSE = {
    "status": 403,
    "headers": {"Content-Type": "application/json"},
    "body": '{"error": "forbidden"}',
    "elapsed_ms": 120,
    "url": "https://api.example.com/invoices/4711",
}
_EX_RESPONSES = [
    dict(_EX_RESPONSE),
    dict(_EX_RESPONSE, status=200, body='{"invoice": "invoice 4711", "total": 12}'),
]

_EX_COLLECTION_DATA: Dict[str, Any] = {
    "schema": collection.SCHEMA,
    "version": collection.FORMAT_VERSION,
    "redacted": True,
    "contains_secrets": False,
    "collection": {
        "id": "col-example-shop",
        "name": "Shop API",
        "created": "2026-01-01T00:00:00Z",
        "environments": [
            {"name": "account-a", "variables": [
                {"name": "token", "secret": True, "redacted": True},
                {"name": "user", "secret": False, "value": "alice"},
                {"name": "order_id", "secret": False, "value": "1001"}]},
            {"name": "account-b", "variables": [
                {"name": "token", "secret": True, "redacted": True},
                {"name": "user", "secret": False, "value": "bob"},
                {"name": "order_id", "secret": False, "value": "2002"}]},
        ],
        "root": {
            "type": "folder", "name": "",
            "variables": [{"name": "base", "secret": False, "value": "https://api.example.com"}],
            "headers": [{"name": "Accept", "value": "application/json"}],
            "items": [
                {"type": "folder", "name": "Orders", "items": [
                    {"type": "request", "id": "req-order-read", "name": "Read order",
                     "status": "tested", "tags": ["idor"],
                     "expected": "403 for an order of the other account",
                     "request": {"method": "GET", "url": "{{base}}/orders/{{order_id}}",
                                 "headers": [{"name": "Authorization",
                                              "value": "Bearer {{token}}"}]}},
                    {"type": "request", "id": "req-order-note", "name": "Add note",
                     "status": "untested",
                     "request": {"method": "POST", "url": "{{base}}/orders/{{order_id}}/notes",
                                 "headers": [{"name": "Content-Type",
                                              "value": "application/json"}],
                                 "body": '{"author": "{{user}}", "text": "hello"}'}},
                ]},
                {"type": "request", "id": "req-health", "name": "Health",
                 "request": {"method": "GET", "url": "https://status.example.com/health",
                             "headers": []}},
            ],
        },
    },
}
_EX_COLLECTION = json.dumps(_EX_COLLECTION_DATA, sort_keys=True)


def _example_collection_new() -> str:
    changed = json.loads(_EX_COLLECTION)
    items = changed["collection"]["root"]["items"]
    items[0]["items"][0]["status"] = "finding"
    items[0]["items"][1]["request"]["method"] = "PUT"
    items.pop()
    items.append({"type": "request", "id": "req-profile", "name": "Profile",
                  "request": {"method": "GET", "url": "{{base}}/me", "headers": []}})
    return json.dumps(changed, sort_keys=True)


# --------------------------------------------------------------------------- registry entries

def _op(group: str, name: str, title: str, summary: str,
        run: Callable[[Dict[str, Any], OpContext], Any], params: Tuple[Param, ...],
        tags: Tuple[str, ...], example: Mapping[str, Any], returns: str = "json") -> Operation:
    return Operation(id=f"{group}.{name}", title=title, summary=summary, run=run, params=params,
                     returns=returns, tags=tags, example=example)


def operations() -> List[Operation]:
    """The operations of this module, in a stable order."""
    policy_text = Param("text", "text", required=True, max_chars=_POLICY_CAP,
                        description="Pasted policy page of a bug bounty program (Markdown, plain text or HTML).")
    platform = Param("platform", "string", max_chars=_PLATFORM_CAP,
                     description="Optional platform label such as hackerone or intigriti; recorded, not used to guess rules.")
    checks = Param("assertions", "text", required=True, max_chars=_ASSERTION_TEXT_CAP,
                   description="Checks in the assertion text syntax, one per line, for example: status == 403")
    baseline = Param("baseline", "json",
                     description="Earlier captured response (same keys as a response) for same_as and same_shape checks.")
    document = Param("text", "text", required=True, max_chars=_COLLECTION_CAP,
                     description="Request Lab collection document (JSON text written by RAVEN).")
    folder = Param("folder", "string", max_chars=_PATH_CAP,
                   description="Folder inside the collection, such as Auth/Login; empty means the whole collection.")
    return [
        _op(_REPORTKIT, "program_policy_parse", "Read program policy",
            "Reads a pasted bug bounty policy text offline into a structured summary (assets, "
            "limits, prohibited techniques, rewards, questions) with each rule quoted; a reading "
            "aid that is never applied and never permission.",
            _run_program_policy_parse, (policy_text, platform),
            ("policy", "program", "rules", "summary"), {"text": _EX_POLICY, "platform": "hackerone"}),
        _op(_REPORTKIT, "program_policy_scope_proposal", "Policy scope proposal",
            "Reads a pasted bug bounty policy text offline and returns a scope proposal for a "
            "person to confirm against the program page; the proposal is never applied and the "
            "workspace scope is not read or changed.",
            _run_program_policy_scope_proposal, (policy_text, platform),
            ("policy", "scope", "proposal", "review"), {"text": _EX_POLICY}),
        _op(_REPORTKIT, "program_policy_checklist", "Policy checklist",
            "Lists offline what to check before testing under a pasted bug bounty policy text: a "
            "checklist, open questions for the program and contradictions inside the text; "
            "review aids, not permission.",
            _run_program_policy_checklist, (policy_text, platform),
            ("policy", "checklist", "questions", "review"), {"text": _EX_POLICY}),
        _op(_REPORTKIT, "program_policy_diff", "Compare policy versions",
            "Compares two pasted versions of a bug bounty policy text offline and lists the rule "
            "changes as stricter or looser; a looser reading must be confirmed on the live policy "
            "page and nothing is applied.",
            _run_program_policy_diff,
            (Param("old", "text", required=True, max_chars=_POLICY_CAP,
                   description="Earlier version of the policy text."),
             Param("new", "text", required=True, max_chars=_POLICY_CAP,
                   description="Current version of the policy text.")),
            ("policy", "diff", "rules", "review"), {"old": _EX_POLICY, "new": _EX_POLICY_NEW}),
        _op(_REQLAB, "assertions_evaluate", "Evaluate assertions",
            "Evaluates written checks offline against one captured response supplied as data "
            "(status, headers, body) and reports pass, fail or error per check with masked "
            "values; nothing is sent and an outcome is a measurement.",
            _run_assertions_evaluate,
            (checks,
             Param("status", "integer", description="HTTP status of the captured response."),
             Param("headers", "headers", description="Headers of the captured response."),
             Param("body", "text", max_chars=_MAX_BODY_CHARS,
                   description="Body of the captured response as text."),
             Param("elapsed_ms", "number", description="Measured response time in milliseconds."),
             Param("url", "string", max_chars=_MAX_URL_CHARS,
                   description="URL the response was captured from (used for redirects); never fetched."),
             baseline),
            ("assertions", "response", "retest", "checks"),
            dict(_EX_RESPONSE, assertions=_EX_ASSERTIONS)),
        _op(_REQLAB, "assertions_retest", "Retest summary",
            "Evaluates written checks offline against several captured responses supplied as "
            "data and summarises a retest run: counts per check, checks whose outcome differs "
            "between captures and what did not pass; nothing is sent.",
            _run_assertions_retest,
            (checks,
             Param("responses", "json", required=True,
                   description=f"JSON array of up to {_MAX_RESPONSES} captured responses, each an object with status, headers, body, elapsed_ms and url."),
             baseline),
            ("assertions", "retest", "summary", "responses"),
            {"assertions": _EX_ASSERTIONS, "responses": _EX_RESPONSES}),
        _op(_REQLAB, "assertions_parse", "Parse assertions",
            "Parses assertion text offline into structured checks and their canonical text, "
            "returned as written (expected values included), or reports the line and column of "
            "the first problem; nothing is evaluated or sent.",
            _run_assertions_parse, (checks,),
            ("assertions", "parse", "syntax", "checks"), {"assertions": _EX_ASSERTIONS}),
        _op(_REQLAB, "assertions_preset", "Assertion preset",
            "Builds a ready-made bundle of checks offline (access denied, no server error, no "
            "stack trace, security headers present, not cached, JSON shape unchanged) and returns "
            "it as written from the supplied values; nothing is evaluated or sent.",
            _run_assertions_preset,
            (Param("name", "enum", required=True, choices=_PRESETS,
                   description="Preset to build."),
             Param("markers", "list",
                   description="access-denied: texts only the protected resource shows, such as an invoice number."),
             Param("statuses", "list",
                   description="access-denied: status codes that count as refused (default 401, 403, 404)."),
             Param("header_names", "list",
                   description="security-headers-present: headers that must be present; not-cached: headers that report a cache hit."),
             Param("categories", "list",
                   description="no-stack-trace: error text categories to look for (default stack-trace)."),
             Param("selector", "string", max_chars=512,
                   description="json-shape-unchanged: JSON path of the value to compare (default the whole body)."),
             Param("ignore_case", "boolean", default=False,
                   description="access-denied: compare the markers without regard to case."),
             Param("severity", "enum", default="default", choices=_SEVERITY_CHOICES,
                   description="Review priority of a failed check; default keeps the preset's own.")),
            ("assertions", "preset", "checks", "retest"),
            {"name": "access-denied", "markers": ["invoice 4711"], "statuses": ["401", "403"]}),
        _op(_REQLAB, "collection_summary", "Collection summary",
            "Reads a Request Lab collection document offline and lists its folders and requests "
            "with masked URLs, its environments by variable name only and its test coverage; "
            "nothing is sent or stored.",
            _run_collection_summary, (document, folder, _LIMIT, _OFFSET),
            ("collection", "requests", "summary", "coverage"), {"text": _EX_COLLECTION}),
        _op(_REQLAB, "collection_export", "Export collection (masked)",
            "Exports a Request Lab collection document offline as RAVEN JSON or a Postman v2.1 "
            "collection, always with secrets masked; the text is returned in the result, nothing "
            "is written or sent.",
            _run_collection_export,
            (document,
             Param("format", "enum", default="raven", choices=_EXPORT_FORMATS,
                   description="Export format: the RAVEN collection document or a Postman v2.1 collection.")),
            ("collection", "export", "postman", "masked"),
            {"text": _EX_COLLECTION, "format": "postman"}),
        _op(_REQLAB, "collection_plan", "Plan collection run",
            "Describes offline what the requests of a collection folder would look like with one "
            "environment applied, each with a scope label from the workspace scope; a plan for "
            "review that says sent false, because nothing is sent.",
            _run_collection_plan,
            (document, folder,
             Param("environment", "string", max_chars=_NAME_CAP,
                   description="Name of the environment to apply; empty applies folder variables only."),
             _LIMIT, _OFFSET,
             Param("max_body_chars", "integer", default=_DEFAULT_BODY_CHARS,
                   description=f"Cut each request body after this many characters (0 to {_MAX_BODY_SHOWN}).")),
            ("collection", "plan", "scope", "review"),
            {"text": _EX_COLLECTION, "folder": "Orders", "environment": "account-a"}),
        _op(_REQLAB, "collection_diff", "Compare collections",
            "Compares two Request Lab collection documents offline and lists the requests that "
            "were added, removed or changed, with masked values; nothing is sent or stored.",
            _run_collection_diff,
            (Param("old", "text", required=True, max_chars=_COLLECTION_CAP,
                   description="Earlier collection document (JSON text)."),
             Param("new", "text", required=True, max_chars=_COLLECTION_CAP,
                   description="Current collection document (JSON text)."),
             Param("limit", "integer", default=100,
                   description=f"Maximum entries returned per list (1 to {_MAX_LIMIT}).")),
            ("collection", "diff", "requests", "review"),
            {"old": _EX_COLLECTION, "new": _example_collection_new()}),
    ]
