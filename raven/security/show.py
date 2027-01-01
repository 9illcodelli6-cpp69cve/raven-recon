"""Text from a target or a model, as a person may safely read it.

An approval is worth what the person saw. So nothing here is dropped in silence: a character that does not
show, or that moves other text, is spelled out (``⟨U+202E⟩``), a cut says how much is missing and keeps both
ends, and the fields of the missing part are named.
"""
from __future__ import annotations

import json
import re
import shutil
import unicodedata
from collections import Counter
from typing import List, NamedTuple, Tuple
from urllib.parse import unquote_plus

MAX_FIELDS = 30

# Controls, formats (bidi, zero width, tags), surrogates, private use, unassigned, line and paragraph separators.
_BAD = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})
# Blank on the screen although Unicode calls them letters or marks.
_BLANK = frozenset("\u034f\u115f\u1160\u17b4\u17b5\u180b\u180c\u180d\u180f\u2800\u3164\uffa0")
_MARKS = 4              # accents stacked on one letter; more of them paint over the lines around it


def _escape(c: str, before: str, strict: bool) -> bool:
    if c in "\n\t" or " " <= c <= "~":
        return False
    if c in _BLANK or "\U000e0100" <= c <= "\U000e01ef":
        return True
    if "\ufe00" <= c <= "\ufe0f":                 # a variation selector belongs to an emoji or a symbol
        return before < "\u00a9" or "\ufe00" <= before <= "\ufe0f"
    kind = unicodedata.category(c)
    return kind in _BAD or strict and (kind == "Zs" or c in "⟨⟩")


def visible(text, strict: bool = False) -> str:
    """``text`` with every character that hides or reorders something spelled out; line breaks and tabs stay.
    Arabic, Hebrew and other scripts stay as they are. ``strict`` (approval cards) also spells out the spaces that
    are not U+0020, and ``⟨⟩`` themselves, so that no text can imitate a mark made here."""
    text = str(text).replace("\r\n", "\n")
    if text.isascii() and text.replace("\n", "").replace("\t", "").isprintable():
        return text
    out: List[str] = []
    before, run, marks = "", 0, 0
    for c in text:
        marks = marks + 1 if unicodedata.category(c) in ("Mn", "Me") else 0
        if not _escape(c, before, strict) and marks <= _MARKS:
            out.append(c)
            run = 0
        elif c == before and run:                 # one mark for a run of the same character
            run += 1
            out[-1] = f"⟨U+{ord(c):04X} ×{run}⟩"
        else:
            run = 1
            out.append(f"⟨U+{ord(c):04X}⟩")
        before = c
    return "".join(out)


def one_line(text, limit: int = 300) -> str:
    """``text`` on one line, for a note of RAVEN that quotes it: it cannot start a line of its own."""
    text = visible(text, strict=True)
    short = text[:limit].replace("\n", " ⏎ ").replace("\t", " ")
    return short + (f" ⟨{len(text) - limit} more characters⟩" if len(text) > limit else "")


class Excerpt(NamedTuple):
    text: str               # what is shown
    start: int              # the part that is not shown: ``full[start:end]``
    end: int

    @property
    def hidden(self) -> int:
        return self.end - self.start


def excerpt(text: str, head: int = 3000, tail: int = 1000, strict: bool = False) -> Excerpt:
    """Both ends of ``text``, with a mark between them that says how much is missing."""
    if len(text) <= head + tail + 200:
        return Excerpt(visible(text, strict), 0, 0)
    end = len(text) - tail
    mark = f"\n⟨RAVEN: {end - head} of {len(text)} characters are not shown here⟩\n"
    return Excerpt(visible(text[:head], strict) + mark + visible(text[end:], strict), head, end)


# ── fields a reader should know about ────────────────────────────────────────

WEIGHTY = re.compile(r"admin|role|perm|priv|scope|group|owner|user|account|member|tenant|email|phone|price|amount|total|balance|credit|"
                     r"discount|currency|quantity|plan|quota|pass|pwd|token|secret|key|delete|remove|confirm|force|status|verif|approv|"
                     r"enabled|active|url|uri|callback|redirect|webhook|host|command|cmd|exec", re.I)
_FIELD = re.compile(r"""["']([^"'\\\s]{1,80})["']\s*:\s*("(?:[^"\\]|\\.){0,200}|[^\s,}\]"{\[][^,}\]\n]{0,200})"""   # JSON
                    r"""|(?:^|[&?;\n])([^=&?;\s"'<>{}]{1,80})=([^&;\n]{0,200})"""                                      # form, query
                    r"""|\bname="([^"\n]{1,80})"(?:;[^\n]{0,200})?\r?\n(?:[^\n]{1,200}\n)?\r?\n([^\n]{0,200})"""         # multipart
                    r"""|<([A-Za-z_][\w.:-]{0,80})(?:\s[^<>]{0,200})?>([^<>]{0,200})</""")                               # XML


def fields(text: str) -> List[Tuple[str, str]]:
    """Names and values that look like parameters in JSON, form, multipart or XML text, also in a piece of it."""
    out = []
    for m in _FIELD.finditer(text):
        name, value = next((m[i], m[i + 1]) for i in (1, 3, 5, 7) if m[i] is not None)
        if m[3] is not None:
            name, value = unquote_plus(name), unquote_plus(value)
        out.append((name, value.strip().strip('"')))
    return out


def _json_pairs(text: str) -> List[Tuple[str, object]]:
    pairs: List[Tuple[str, object]] = []
    if not text[:100].lstrip().startswith(("{", "[")) or len(text) > 1_000_000:
        return pairs
    plain = set(re.findall(r'"([^"\\]{0,200})"\s{0,20}:', text))

    def keep(items):
        times = Counter(k for k, _ in items)
        pairs.extend((k, v) for k, v in items if times[k] > 1 or k not in plain and len(k) <= 200)
        return dict(items)
    try:
        json.loads(text, object_pairs_hook=keep)
    except (ValueError, RecursionError):
        return []
    return pairs


def unseen_fields(text: str, cut: Excerpt) -> List[dict]:
    """The parameters of ``text`` that its excerpt does not show as they will be read: those in the missing part,
    JSON names that are given twice (the last one counts) or spelled with escapes. Weighty ones first."""
    found = {}
    if cut.hidden:
        part = text[max(0, cut.start - 300):cut.end + 300]
        for name, value in fields(part):
            found[name] = (value, "not shown")
    for name, value in _json_pairs(text):
        found[name] = (value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)[:200], "given twice or spelled with escapes")
    rows = [{"name": one_line(n, 80), "value": one_line(v, 80), "why": why, "weighty": bool(WEIGHTY.search(n))} for n, (v, why) in found.items()]
    return sorted(rows, key=lambda r: not r["weighty"])


def fields_note(rows: List[dict]) -> str:
    parts = [f'{r["name"]} = {r["value"]}' if r["weighty"] or r["why"] != "not shown" else r["name"] for r in rows[:MAX_FIELDS]]
    return ", ".join(parts) + (f" and {len(rows) - MAX_FIELDS} more" if len(rows) > MAX_FIELDS else "")


# ── the terminal ─────────────────────────────────────────────────────────────

def _width(c: str) -> int:
    return 0 if unicodedata.combining(c) else 2 if unicodedata.east_asian_width(c) in "WF" else 1


def gutter(text, mark: str = "  │ ", rest: str = "", width: int = 0) -> str:
    """``text`` with ``mark`` before its first line and ``rest`` (default: the same) before the others, long lines
    wrapped by hand: text from outside can then never start at the edge of the terminal, where RAVEN's own lines start."""
    room = max(20, (width or shutil.get_terminal_size((100, 24)).columns) - len(mark) - 1)
    lines = []
    for line in visible(text).expandtabs(4).split("\n"):
        start = used = 0
        for i, c in enumerate(line):
            w = _width(c)
            if used + w > room:
                lines.append(line[start:i])
                start, used = i, 0
            used += w
        lines.append(line[start:])
    return "\n".join((rest if i and rest else mark) + line for i, line in enumerate(lines))
