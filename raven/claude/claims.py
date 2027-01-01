"""Checks what the agent says it found against what RAVEN received.

A candidate has to cite observations of this run with an exact quote from the answer, and, where the class allows
one, a control request whose answer does not hold the quote. Only the quote, the exchange and the control are
compared, by code; whether it is a vulnerability stays the operator's decision. What does not pass is kept as an
unproven note and the agent hears what is missing.

A quote counts only with something the target added: what merely repeats the request proves that the request
arrived. Where the repetition is the flaw itself (``REFLECTED``) the quote needs the text around it.
"""
from __future__ import annotations

import html
import json
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set
from urllib.parse import parse_qsl, unquote, unquote_plus, urlsplit

from ..active.http import is_credential
from .observations import Observation, ObservationLog

CLASSES = ("xss", "injection", "command_execution", "file_read", "ssrf", "access_control", "open_redirect", "cors",
           "header_injection", "cache", "exposure", "misconfiguration", "other")
REFLECTED = frozenset({"xss", "open_redirect", "cors", "header_injection"})
NO_CONTROL = frozenset({"exposure", "misconfiguration"})        # the answer itself is the finding
MIN_QUOTE, MAX_QUOTE, MAX_PROOFS = 6, 2000, 5
# Different in every answer, so their value separates nothing.
_VOLATILE = re.compile(r"(date|age|etag|expires|last-modified|content-length|server-timing|cf-ray|x-runtime|x-amz.*|.*(request|trace|correlation)-?id)", re.I)

FINDING_TOOL = {
    "name": "record_finding", "description": "Save a CANDIDATE finding in the workspace (stays unverified until the operator confirms it). proof cites http_request answers of this run: observation_id (the obs-… in the first line of the answer) and quote, an exact piece of its headers or body that shows the flaw and that the target added; text you sent yourself does not count. control_observation_id = the same request without the cause (harmless value, other account, no session), whose answer must not hold the quote; required for every class but exposure and misconfiguration. RAVEN compares them with what it received. If something is missing it is kept only as an unproven note and you are told what. Findings of active_scan and start_hunt are saved already: do not record them again.",
    "input_schema": {"type": "object", "properties": {
        "title": {"type": "string"}, "url": {"type": "string"},
        "severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"]},
        "class": {"type": "string", "enum": list(CLASSES)}, "description": {"type": "string"},
        "proof": {"type": "array", "minItems": 1, "maxItems": MAX_PROOFS, "items": {
            "type": "object", "properties": {"observation_id": {"type": "string"}, "quote": {"type": "string"}},
            "required": ["observation_id", "quote"], "additionalProperties": False}},
        "control_observation_id": {"type": "string"}},
        "required": ["title", "url", "severity", "class", "description", "proof"], "additionalProperties": False}}


@dataclass
class Verdict:
    missing: List[str] = field(default_factory=list)
    evidence: str = ""
    cited: List[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.missing


def _plain(text: Any) -> str:
    """Without invisible characters: the model's copy may have been cleaned of them."""
    return "".join(c for c in str(text).replace("\r\n", "\n") if c in "\n\t" or unicodedata.category(c) not in ("Cf", "Cc"))


def _answer(seen: Observation) -> str:
    """Headers and body as received. The status line is left out: a status alone is no quote."""
    heads = [f"{k}: {v}" for k, v in (seen.response.get("headers") or {}).items() if not _VOLATILE.fullmatch(str(k))]
    return _plain("\n".join(heads) + "\n\n" + (seen.response.get("body") or ""))


def _leaves(value: Any) -> List[str]:
    if isinstance(value, dict):
        return [s for v in value.values() for s in _leaves(v)]
    if isinstance(value, list):
        return [s for v in value for s in _leaves(v)]
    return [str(value)]


def _sent(seen: Observation) -> Set[str]:
    """Every value of the request, raw and decoded."""
    req = seen.request
    url, body = urlsplit(str(req.get("url"))), str(req.get("body") or "")
    values = [str(req.get("url")), url.netloc, url.query, body, *url.path.split("/"), *(str(v) for v in (req.get("headers") or {}).values())]
    values += [v for _, v in parse_qsl(url.query, keep_blank_values=True) + parse_qsl(body, keep_blank_values=True)]
    try:
        values += _leaves(json.loads(body))
    except ValueError:
        pass
    out = {_plain(x) for v in values for x in (v, unquote(v), unquote_plus(v))}
    return {v for v in out if len(v) >= 3}


def _added(quote: str, sent: Set[str]) -> List[str]:
    """The pieces of the quote that were not in the request, also when it came back HTML-encoded."""
    forms = {f for v in sent for f in (v, html.escape(v), html.escape(v, quote=False), html.escape(v).replace("&#x27;", "&#39;"), json.dumps(v)[1:-1])}
    forms = {f for f in forms if f and f in quote}
    if not forms:
        return [quote]
    return re.split("|".join(re.escape(f) for f in sorted(forms, key=len, reverse=True)), quote)


def _size(text: str) -> int:
    return len("".join(text.split()))


def _family(url: str) -> tuple:
    p = urlsplit(url)
    return p.scheme, p.hostname, p.port or {"http": 80, "https": 443}.get(p.scheme), [unquote(s) for s in p.path.rstrip("/").split("/")]


def _same_place(claimed: str, sent: str) -> bool:
    """Same origin and path; the finding may write a path piece as ``{id}``, ``:id`` or ``*``."""
    a, b = _family(claimed), _family(sent)
    return a[:3] == b[:3] and len(a[3]) == len(b[3]) and all(x == y or x.startswith((":", "{")) or x == "*" for x, y in zip(a[3], b[3]))


def _differs(a: Dict[str, Any], b: Dict[str, Any]) -> List[str]:
    """Which parts of two requests are not the same."""
    x, y = urlsplit(str(a.get("url"))), urlsplit(str(b.get("url")))
    out = ["method"] if a.get("method") != b.get("method") else []
    out += ["path"] if x.path != y.path else []
    qa, qb = dict(parse_qsl(x.query, keep_blank_values=True)), dict(parse_qsl(y.query, keep_blank_values=True))
    out += [f"parameter {k}" for k in sorted(qa.keys() | qb.keys()) if qa.get(k) != qb.get(k)]
    ha, hb = ({str(k).lower(): v for k, v in (r.get("headers") or {}).items()} for r in (a, b))
    out += [f"header {k}" for k in sorted(ha.keys() | hb.keys()) if ha.get(k) != hb.get(k)]
    return out + (["body"] if (a.get("body") or "") != (b.get("body") or "") else [])


def _header(seen: Observation, name: str) -> str:
    return next((str(v) for k, v in (seen.response.get("headers") or {}).items() if str(k).lower() == name), "")


def _contradicted(kind: str, seen: Observation, quote: str) -> Optional[str]:
    """Why this answer cannot show that class, or None."""
    status = int(seen.response.get("status") or 0)
    if kind == "access_control" and status in (401, 403, 404):
        return f"{seen.id} was refused (HTTP {status})"
    if kind == "open_redirect":
        where, own = _header(seen, "location"), urlsplit(str(seen.request.get("url"))).hostname
        target = urlsplit(where.replace("\\", "/")).hostname
        if 300 <= status < 400 and (not target or target == own):
            return f"{seen.id} does not lead to another host ({'its Location stays here' if where else 'it has no Location'})"
    if kind == "xss":
        kind_of = re.search(r"json|text/plain", _header(seen, "content-type"), re.I)
        if kind_of:                              # no text of the target in here: this is told in RAVEN's name
            return f"{seen.id} is not a page a browser would run ({kind_of[0].lower()})"
        if not re.search(r"[<>\"'`]|javascript:", quote, re.I):
            return f"the quote of {seen.id} holds no character that ends its context: it came back encoded"
    if kind == "cors" and not _header(seen, "access-control-allow-origin"):
        return f"{seen.id} has no Access-Control-Allow-Origin header"
    return None


def _show(seen: Observation) -> str:
    req = seen.request
    heads = [f"{k}: {'[REDACTED]' if is_credential(str(k)) else v}" for k, v in (req.get("headers") or {}).items()]
    return "\n".join([f"{seen.id}: {req.get('method')} {req.get('url')}", *heads, *(["", str(req["body"])[:2000]] if req.get("body") else []),
                      f"-> HTTP {seen.response.get('status')}, {len(seen.response.get('body') or '')} characters"])


def judge(claim: Dict[str, Any], log: ObservationLog) -> Verdict:
    """Compare a claim with the recorded exchanges. Never raises for odd input of the model."""
    v, kind = Verdict(), str(claim.get("class") or "")
    if kind not in CLASSES:
        v.missing.append(f"class must be one of {', '.join(CLASSES)}")
    rows = claim.get("proof")
    rows = [r for r in rows if isinstance(r, dict)][:MAX_PROOFS] if isinstance(rows, list) else []
    if not rows:
        v.missing.append("proof: cite at least one observation_id with an exact quote from its answer")
    control = None
    if claim.get("control_observation_id"):
        control = log.get(claim["control_observation_id"])
        if control is None or not control.response:
            v.missing.append(f"control {str(claim['control_observation_id'])[:40]} is no HTTP answer of this run")
            control = None
    elif kind not in NO_CONTROL and rows:
        v.missing.append("control_observation_id: send the same request without the cause and cite its answer")
    parts, untested, placed = [], ["whether it has an impact beyond the quoted answer"], False
    for row in rows:
        quote = _plain(row.get("quote") or "").strip()
        seen = log.get(row.get("observation_id"))
        if seen is None or not seen.response:
            v.missing.append(f"{str(row.get('observation_id'))[:40]} is no HTTP answer of this run")
            continue
        answer = _answer(seen)
        if not MIN_QUOTE <= _size(quote) or len(quote) > MAX_QUOTE:
            v.missing.append(f"the quote of {seen.id} needs {MIN_QUOTE} to {MAX_QUOTE} characters")
            continue
        if quote not in answer:
            v.missing.append(f"the quote is not in the headers or body of {seen.id}; copy it exactly (read_observation shows the answer)")
            continue
        added = _added(quote, _sent(seen))
        if kind in REFLECTED:
            if _size("".join(added)) < 3:
                v.missing.append(f"the quote of {seen.id} is only what you sent: include the text around it")
        elif not any(_size(a) >= MIN_QUOTE for a in added):
            v.missing.append(f"the quote of {seen.id} only repeats what you sent: quote what the target added")
        why = _contradicted(kind, seen, quote)
        if why:
            v.missing.append(why)
        placed = placed or _same_place(str(claim.get("url") or ""), str(seen.request.get("url")))
        again = [o for o in log.repeats(seen) if o.response]
        if any(quote not in _answer(o) for o in again):
            v.missing.append(f"the same request answered without the quote another time ({', '.join(o.id for o in again if quote not in _answer(o))[:80]})")
        elif not again:
            untested.append(f"{seen.id} was sent once, not repeated")
        if control is not None:
            other, clean = _differs(seen.request, control.request), _answer(control)
            status = int(control.response.get("status") or 0)
            if _family(str(seen.request.get("url")))[:3] != _family(str(control.request.get("url")))[:3]:
                v.missing.append(f"the control {control.id} went to another origin")
            elif not other:
                v.missing.append(f"the control {control.id} is the same request as {seen.id}")
            elif status == 429 or status >= 500:
                v.missing.append(f"the control {control.id} failed itself (HTTP {status}): it shows nothing")
            elif quote in clean or kind not in REFLECTED and not any(_size(a) >= MIN_QUOTE and a.strip() not in clean for a in added):
                v.missing.append(f"the control {control.id} answers the same: the quote does not depend on the cause")
            else:
                if len(other) > 1:
                    untested.append(f"which of the differences to the control causes it ({', '.join(other)[:200]})")
                parts.append(f"Control, without the quote (differs in {', '.join(other)[:200]})\n{_show(control)}")
                v.cited.append(control.id)
        parts.insert(0, f"Quote from {seen.id}\n{quote}\n\n{_show(seen)}")
        v.cited.append(seen.id)
    if v.cited and not placed:
        v.missing.append("the url of the finding is none of the cited requests")
    if kind in NO_CONTROL and control is None:
        untested.append("no control request was cited")
    v.evidence = "\n\n".join(dict.fromkeys(parts)) + "\n\nChecked by RAVEN: each quote is in the answer it received and is not just the request repeated."
    v.evidence += "\nNot tested: " + "; ".join(dict.fromkeys(untested)) + "."
    v.missing = list(dict.fromkeys(v.missing))
    return v
