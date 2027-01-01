"""What did an action change? Turns an answer that shows the state (balance, order list, cart) into countable
facts, and two such answers into the difference between them.

Tests repeat an action with other data (another coupon, another order), so the state itself never repeats. The
*change* does: one order more, 10 less to pay. ``facts`` therefore folds lists (element counts, sums per key),
blanks the values the test itself sent, and leaves out what changes without meaning: ids of new objects, times,
long hex strings. ``change`` subtracts.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from typing import Iterable

from .compare import MAX_COMPARE, normalise
from .http import Resp

MAX_NODES = 20_000
_ID_WORDS = frozenset("id uuid guid number no ref reference nonce token hash etag".split())
_TIME_WORDS = frozenset("at time timestamp date expires uptime".split())
_NUMBER = re.compile(r"\d[\d.,]*\d|\d")


def _last_word(name: str) -> str:
    """``orderId``, ``order_id`` -> ``id``; ``paid`` stays ``paid``."""
    return (re.findall(r"[A-Z]?[a-z]+|[A-Z]+", name[-200:]) or [""])[-1].lower()


def _blank(text: str, own: frozenset) -> str:
    if text.strip() in own:
        return "~"
    for value in sorted((v for v in own if not re.fullmatch(r"[\d.,]+", v)), key=len, reverse=True):
        text = re.sub(rf"(?<!\w){re.escape(value)}(?!\w)", "~", text)
    return normalise(text)


def _value(text: str) -> float:
    """``1,234.50`` and ``1.234,50`` -> 1234.5."""
    whole, sep, cents = re.fullmatch(r"([\d.,]*?)(?:([.,])(\d{1,2}))?", text).groups()
    return float(re.sub(r"\D", "", whole) + (f".{cents}" if sep else "")) if re.sub(r"\D", "", whole) else float(f"0.{cents or 0}")


def _json_facts(doc, own: frozenset) -> Counter:
    out, todo = Counter(), [(doc, ())]
    for _ in range(MAX_NODES):
        if not todo:
            break
        node, path = todo.pop()
        last = _last_word(path[-1]) if path else ""
        if isinstance(node, dict):
            todo += [(v, path + (_blank(str(k), own),)) for k, v in node.items()]
        elif isinstance(node, list):
            out[path, "entries"] += len(node)
            todo += [(v, path) for v in node]
        elif last in _TIME_WORDS:
            continue
        elif last in _ID_WORDS:
            out[path, "present"] += node is not None
        elif isinstance(node, (int, float)) and not isinstance(node, bool):
            out[path, "sum"] += node if abs(node) < 1e9 else 0
        else:
            out[path, _blank(str(node), own)[:120]] += 1
    return out


def _text_facts(resp: Resp, own: frozenset) -> Counter:
    from .tools.authz import _without_scripts
    out = Counter()
    for line in re.split(r"<[^<>]{0,2000}>|[\r\n]+", _without_scripts(resp.body[:MAX_COMPARE])):
        line = " ".join(_blank(line, own).split())[:300]
        if not line:
            continue
        shape = _NUMBER.sub("0", line)
        out[(shape,), "lines"] += 1
        for i, m in enumerate(_NUMBER.finditer(line)):
            kind = "amount" if re.search(r"[.,]\d{1,2}$", m[0]) else "number"
            out[(shape,), f"{kind} {i + 1}"] += _value(m[0])
    return out


def facts(resp: Resp, own: Iterable[str] = ()) -> Counter:
    """``{(path, what): count or sum}``. ``own``: values the test sent, which differ between repetitions."""
    own = frozenset(v for v in own if len(v) >= 3)
    if not resp.is_html:
        try:
            return _json_facts(json.loads(resp.body[:2_000_000]), own)
        except (ValueError, RecursionError):
            pass
    return _text_facts(resp, own)


def moved(before: Counter, after: Counter) -> set:
    """Keys that differ."""
    return {k for k in before.keys() | after.keys() if round(after[k] - before[k], 4)}


def change(before: Counter, after: Counter, noise: Iterable = ()) -> dict:
    """``{key: difference}``. Whole numbers in text lines that were added or removed may be ids, so they do not count."""
    noise = set(noise)
    out = {k: round(after[k] - before[k], 4) for k in moved(before, after) - noise}
    grown = {path for path, what in out if what == "lines"}
    return {k: v for k, v in out.items() if not (k[0] in grown and k[1].startswith("number "))}


def describe(diff: dict, limit: int = 6) -> str:
    """One short line for people."""
    rows = [f"{'.'.join(path) or 'answer'} [{what}] {value:+g}" for (path, what), value in
            sorted(diff.items(), key=lambda r: (r[0][1] not in ("sum", "entries"), not r[0][1].startswith("amount"), str(r[0])))]
    return "; ".join(r[:140] for r in rows[:limit]) + (f"; and {len(rows) - limit} more" if len(rows) > limit else "") or "no change"
