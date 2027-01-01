"""Line differences of two texts, and the same form read from a patch file."""
from __future__ import annotations

import re
from bisect import bisect_left
from collections import Counter
from dataclasses import dataclass, field
from difflib import SequenceMatcher

from .objects import GitError

MAX_PAIRS = 60_000                  # lines x lines given to difflib, whose worst case is far from linear
MAX_PATCH_FILES = 5_000


@dataclass
class Hunk:
    """Changed lines: ``old`` from line ``a`` and ``new`` from line ``b`` (from 1), with unchanged lines around them."""

    a: int
    b: int
    old: list
    new: list
    before: list = field(default_factory=list)
    after: list = field(default_factory=list)


@dataclass
class Change:
    """One file. ``before`` and ``after`` are its full texts, or None when only the hunks are known (a patch file)."""

    path: str
    was: str = ""                   # old path of a renamed file
    hunks: list = field(default_factory=list)
    before: str = None
    after: str = None
    mode: tuple = (0, 0)            # file modes, 0 where the file did not exist
    status: str = "changed"         # changed | added | deleted | renamed
    functions: set = field(default_factory=set)      # names of the functions it changed, once examined


def _matches(a: list, b: list, a0: int, b0: int, out: list, depth: int = 0) -> None:
    """Append ``(index in a, index in b, length)`` of equal blocks: common ends first, then lines that occur once in
    both texts (they rarely match by accident), then difflib for what is small."""
    start = 0
    while start < len(a) and start < len(b) and a[start] == b[start]:
        start += 1
    if start:
        out.append((a0, b0, start))
    end = 0
    while end < len(a) - start and end < len(b) - start and a[-1 - end] == b[-1 - end]:
        end += 1
    x, y = a[start:len(a) - end], b[start:len(b) - end]
    a0, b0 = a0 + start, b0 + start
    if x and y:
        ca, cb = Counter(x), Counter(y)
        where = {line: j for j, line in enumerate(y) if cb[line] == 1}
        pairs = [(i, where[line]) for i, line in enumerate(x) if ca[line] == 1 and line in where]
        anchors = _rising(pairs) if depth < 60 else []
        if anchors:
            i0 = j0 = 0
            for i, j in [*anchors, (len(x), len(y))]:
                if i > i0 and j > j0:
                    _matches(x[i0:i], y[j0:j], a0 + i0, b0 + j0, out, depth + 1)
                if i < len(x):
                    out.append((a0 + i, b0 + j, 1))
                i0, j0 = i + 1, j + 1
        elif len(x) * len(y) <= MAX_PAIRS:
            out += [(a0 + m.a, b0 + m.b, m.size) for m in SequenceMatcher(None, x, y, False).get_matching_blocks() if m.size]
    if end:
        out.append((a0 + len(x), b0 + len(y), end))


def _rising(pairs: list) -> list:
    """Longest run of pairs that rises in both numbers."""
    tails, ends, prev = [], [], [-1] * len(pairs)
    for n, (_, j) in enumerate(pairs):
        k = bisect_left(tails, j)
        if k == len(tails):
            tails.append(j)
            ends.append(n)
        else:
            tails[k], ends[k] = j, n
        prev[n] = ends[k - 1] if k else -1
    out, n = [], ends[-1] if ends else -1
    while n >= 0:
        out.append(pairs[n])
        n = prev[n]
    return out[::-1]


def lines_of(text: str) -> list:
    """Lines as the lexer counts them: only a line feed ends one."""
    rows = text.replace("\r\n", "\n").split("\n")
    return rows[:-1] if rows and not rows[-1] else rows


def hunks(old: str, new: str, context: int = 4) -> list:
    """Changed places of two texts. Changes less than three lines apart are one place."""
    a, b = lines_of(old), lines_of(new)
    same: list = []
    _matches(a, b, 0, 0, same)
    spans, i, j = [], 0, 0
    for x, y, n in [*sorted(same), (len(a), len(b), 0)]:
        if x > i or y > j:
            if spans and i - spans[-1][1] < 3 and j - spans[-1][3] < 3:
                spans[-1][1], spans[-1][3] = x, y
            else:
                spans.append([i, x, j, y])
        i, j = x + n, y + n
    return [Hunk(p + 1, r + 1, a[p:q], b[r:s], b[max(0, r - context):r], b[s:s + context]) for p, q, r, s in spans]


def _patch_path(text: str) -> str:
    text = text.split("\t")[0].strip()
    if text[:1] == '"' and text[-1:] == '"':
        text = re.sub(r"\\([0-7]{3}|.)", lambda m: bytes([int(m[1], 8) & 255]).decode("latin-1") if len(m[1]) == 3 else m[1], text[1:-1])
        text = text.encode("latin-1", "replace").decode("utf-8", "replace")
    return "" if text == "/dev/null" else re.sub(r"^[abciwo]/", "", text)


_AT = re.compile(r"@@ -(\d{1,9})(?:,(\d{1,9}))? \+(\d{1,9})(?:,(\d{1,9}))? @@")


def read_patch(text: str) -> tuple:
    """``(changes, text before the first file)`` of a unified diff, as ``git diff``, ``git format-patch`` or ``diff -u`` write it.

    The counts in an ``@@`` line decide what belongs to it, so a removed line that reads ``-- a/x`` stays a line."""
    out, head, rows, i = [], [], text.replace("\r\n", "\n").split("\n"), 0
    now = None

    def start(**kw):
        if len(out) >= MAX_PATCH_FILES:
            raise GitError(f"the patch has more than {MAX_PATCH_FILES:,} files")
        out.append(Change(**kw))
        return out[-1]

    fresh = False                                    # a "diff --git" line opened the file and no "+++" named it yet
    while i < len(rows):
        row = rows[i]
        m = _AT.match(row)
        if row.startswith("diff --git "):
            m = re.match(r'diff --git ("?)a/(.*)\1 ("?)b/(.*)\3$', row)
            now, fresh = start(path=_patch_path("b/" + m[4]) if m else ""), True
        elif now and fresh and (m := re.match(r"(old|new|deleted file|new file) mode (\d{6})$", row)):
            mode = int(m[2], 8)
            now.mode = (mode, now.mode[1]) if m[1] in ("old", "deleted file") else (now.mode[0], mode)
            now.status = {"deleted file": "deleted", "new file": "added"}.get(m[1], now.status)
        elif now and fresh and row.startswith("rename from "):
            now.was, now.status = _patch_path(row[12:]), "renamed"
        elif row.startswith("--- ") and i + 1 < len(rows) and rows[i + 1].startswith("+++ "):
            old, new = _patch_path(row[4:]), _patch_path(rows[i + 1][4:])
            if not fresh:
                now = start(path=new or old)
            now.path, fresh = new or old, False
            now.status = "added" if not old else "deleted" if not new else now.status
            i += 1
        elif m and now:
            a, b = int(m[1]), int(m[3])
            left, right = int(m[2] or 1), int(m[4] or 1)
            i = _patch_hunk(rows, i + 1, now, a, b, left, right)
            continue
        elif not out and len(head) < 400:
            head.append(row)
        i += 1
    out = [c for c in out if c.path]
    if not out:
        raise GitError("this is no unified diff")
    return out, "\n".join(head)[:20_000]


def _patch_hunk(rows: list, i: int, now: Change, a: int, b: int, left: int, right: int) -> int:
    """Read the lines of one ``@@`` block and cut it into its changed places."""
    parts = []                                       # (kind, text)
    while i < len(rows) and (left > 0 or right > 0):
        kind, body = rows[i][:1] or " ", rows[i][1:]
        if kind == "\\":
            i += 1
            continue
        if kind not in " +-":
            break
        left, right = left - (kind in " -"), right - (kind in " +")
        parts.append((kind, body))
        i += 1
    hunk, quiet = None, []
    for kind, body in parts:
        if kind == " ":
            quiet.append(body)
            if hunk is not None and len(hunk.after) < 4:
                hunk.after.append(body)
            a, b = a + 1, b + 1
            continue
        if hunk is None or quiet:
            hunk = Hunk(a, b, [], [], quiet[-4:])
            now.hunks.append(hunk)
            quiet = []
        if kind == "-":
            hunk.old.append(body)
            a += 1
        else:
            hunk.new.append(body)
            b += 1
    return i
