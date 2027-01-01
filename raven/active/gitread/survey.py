"""Compare two versions, or mine the commits before one: changed functions with their signals, the routes that reach
them, places that still have the shape a fix removed, guards that vanished and credentials left in old commits."""
from __future__ import annotations

import hashlib
import re
import time
from bisect import bisect_right
from collections import Counter, OrderedDict, defaultdict
from dataclasses import dataclass, field

from ...analyzers.secrets import scan_secrets
from ..routes import extract
from ..routes.lex import Src
from ..routes.model import body_guards
from ..routes.tree import _CONFIG, _EXT, _NEVER, _TESTS, Tree
from . import signals as sg
from .code import calls, enclosing, functions, likeness, shape
from .diff import Change, Hunk, hunks, lines_of
from .objects import Commit, GitError, Missing, Repo, Spent, TooBig

MAX_TEXT = 1_500_000                # bytes of a file that is compared
MAX_TREE_TEXT = 80_000_000
MAX_CHANGED = 400                   # files of one commit; more is an import or a reformat
MAX_LINE = 2_000
MAX_HUNKS = 3_000                   # changed places of one file
MAX_DEEP = 500                      # file changes of the history that are read with full texts
SIBLING_LIKENESS = 0.5
CHECK_LIKENESS = 0.65               # when only the class of a condition says what the fix was
SECRET_CHUNK = 200_000
MAX_ADDED = 200_000_000             # characters of added lines that are searched for credentials
FIXES = ("guard_added", "check_added", "escape_added", "hardened", "permission_changed", "check_changed")
LOSSES = ("guard_removed", "check_removed", "escape_removed", "weakened", "public_added", "limit_removed")
_SKIP = re.compile(r"(?:^|/)(?:third_party|external|deps|dist|generated|gen|locales?|i18n)/|\.(?:min\.\w+|pb\.go|pb\.\w+|g\.cs|map|svg|md|rst|txt|adoc|snap|csv|po)$|_(?:generated|gen|pb2?)\.\w+$", re.I)
_TEMPLATE = re.compile(r"\.(?:html?|erb|ejs|hbs|vue|svelte|twig|jinja2?|j2|cshtml|jsp|haml|slim|tmpl|gohtml|ya?ml|json|toml|xml|ini|conf|cfg|properties|env)$|(?:^|/)(?:nginx[\w.-]*|\.htaccess|\.env[\w.-]*)$", re.I)
_COMMENT = re.compile(r"\s*(?://|#(?!\[|!)|/?\*|<!--|--\s)")


def language(path: str) -> str:
    dot = path.rfind(".")
    return _EXT.get(path[dot:].lower(), "") if dot > 0 else ""


def foreign(path: str) -> bool:
    """Code of someone else, generated code, and prose."""
    return bool(set(path.split("/")[:-1]) & _NEVER) or bool(_SKIP.search(path)) and not sg.MANIFEST.search(path)


def is_test(path: str) -> bool:
    return bool(_TESTS.search(path))


def decode(data: bytes) -> str:
    return "" if b"\0" in data[:8000] else data.decode("utf-8", "replace").replace("\r\n", "\n")


@dataclass(frozen=True)
class Before:
    """What the search of siblings needs of a function as it was. The tokens of its file are not kept."""

    lang: str
    name: str
    shape: frozenset
    calls: frozenset
    made: frozenset                 # functions of the file that the change itself created


@dataclass
class Item:
    """One changed function, or a changed place outside any function."""

    path: str
    func: str
    line: int                       # in the new version; in the old one when the place is gone
    signals: list
    excerpt: list = field(default_factory=list)
    lines: int = 0                  # changed lines
    test: bool = False
    fresh: bool = False             # the function is new: its checks repair nothing
    routes: list = field(default_factory=list)
    old: Before = None
    weak: list = field(default_factory=list)

    @property
    def score(self) -> float:
        rows = sorted((s.weight for s in self.signals), reverse=True)
        return round(rows[0] + 0.25 * sum(rows[1:9]) + (2 if self.routes else 0), 2) if rows else 0.0

    def has(self, kinds) -> list:
        return [s for s in self.signals if s.kind in kinds]


class Side:
    """One side of a changed file as tokens. Of a patch file only the hunks are known: they are put together and
    ``at`` maps their lines back."""

    def __init__(self, change: Change, new: bool):
        text, self.at, self.changed = change.after if new else change.before, None, set()
        rows = []
        if text is None:
            self.at, rows = [0], []
            for h in change.hunks:
                body, first = (h.new, h.b) if new else (h.old, h.a)
                rows += [*h.before, *body, *h.after, ""]
                start = first - len(h.before)
                self.changed |= set(range(len(self.at) + len(h.before), len(self.at) + len(h.before) + len(body)))
                self.at += range(start, start + len(h.before) + len(body) + len(h.after) + 1)
            text = "\n".join(r[:MAX_LINE] for r in rows)
            if language(change.path) == "php" and "<?" not in text:
                text = "<?php " + text
        else:
            for h in change.hunks:
                body, first = (h.new, h.b) if new else (h.old, h.a)
                self.changed |= set(range(first, first + len(body)))
        self.src = Src(change.path, text, language(change.path))
        self._funcs = None

    @property
    def funcs(self) -> list:
        if self._funcs is None:
            self._funcs = functions(self.src)
        return self._funcs

    def real(self, line: int) -> int:
        return line if self.at is None else self.at[min(line, len(self.at) - 1)]

    def index(self, real: int) -> int:
        """Own line of a real one (the last that is not behind it)."""
        return real if self.at is None else max(0, bisect_right(self.at, real) - 1)

    def facts(self) -> list:
        return sg.facts(self.src, self.changed) if self.changed else []


def _code_rows(rows: list) -> list:
    return [r for r in rows if not _COMMENT.match(r)]


def screen(change: Change) -> float:
    """Weight of a change by its hunks alone: cheap enough for every commit."""
    change.hunks = change.hunks[:MAX_HUNKS]
    top = 0.0
    if language(change.path):
        thin = Change(change.path, hunks=change.hunks)
        top = max((s.weight for s in sg.compare(Side(thin, False).facts(), Side(thin, True).facts())), default=0.0)
    return max([top, *(s.weight for h in change.hunks for s in sg.rewrites(_code_rows(h.old), _code_rows(h.new)))])


def examine(change: Change) -> list:
    """Items of one changed file."""
    path, out = change.path, []
    first = change.hunks[0] if change.hunks else Hunk(1, 1, [], [])
    size = sum(len(h.old) + len(h.new) for h in change.hunks)
    test = is_test(path)
    general = []
    if all(m >> 12 == 8 for m in change.mode) and ~change.mode[0] & change.mode[1] & 0o111 and not test:
        general.append(sg.Signal("mode_changed", 2, f"the file became executable ({change.mode[0] & 0o777:o} -> {change.mode[1] & 0o777:o})"))
    if change.mode[1] >> 12 == 10 and change.mode[0] != change.mode[1]:
        general.append(sg.Signal("link_added", 3, f"a symbolic link was added; it points to {sg.safe_text(change.after or '?', 200)}"))
    if sg.MANIFEST.search(path):
        general += [s for h in [Hunk(1, 1, sum((h.old for h in change.hunks), []), sum((h.new for h in change.hunks), []))] for s in sg.dependencies(h.old, h.new)]
    if test:
        rows = [s for h in change.hunks for s in sg.tests(h.old, h.new, h.b)]
        rows = [s for s in rows if not (s.kind == "test_removed" and any(o.name == s.name for o in rows if o.kind == "test_added"))]
        return [Item(path, "", rows[0].line or first.b, rows, [], size, True)] if rows else []
    if general:
        out.append(Item(path, "", first.b, general, [], size))
    if change.status in ("added", "deleted") and not language(path) or foreign(path):
        return out
    if not language(path):
        rows = [(h, sg.rewrites(_code_rows(h.old), _code_rows(h.new))) for h in change.hunks] if _TEMPLATE.search(path) else []
        return out + [Item(path, "", h.b, found, sg.excerpt(h.old, h.new), len(h.old) + len(h.new), weak=[s.name for s in found]) for h, found in rows if found]
    if change.status == "deleted":
        return out
    return out + _functions(change)


def _functions(change: Change) -> list:
    change.hunks = change.hunks[:MAX_HUNKS]
    old, new = Side(change, False), Side(change, True)
    names = {f.name for f in new.funcs if f.name}
    renamed: dict = {}

    def place(side, line, hunk):
        f = enclosing(side.funcs, line)
        name = f.name if f else ""
        if side is old and name and name not in names and change.before is not None:
            if name not in renamed:
                mine = shape(old.src, f.a, f.b)
                known = {g.name for g in old.funcs}
                best = max(((likeness(mine, shape(new.src, g.a, g.b)), g.name) for g in new.funcs[:400] if g.name and g.name not in known), default=(0, ""))
                renamed[name] = best[1] if best[0] >= 0.6 else None
            name = renamed[name] if renamed[name] else name
            return (name, 0) if renamed.get(f.name) else (None, 0)          # the function is gone with all it held
        return (name, 0) if name else ("", hunk)

    begins = [h.a for h in change.hunks], [h.b for h in change.hunks]

    groups = defaultdict(lambda: ([], [], [], []))             # removed facts, added facts, hunks, rewrites
    for side, n in ((old, 0), (new, 1)):
        for f in side.facts():
            key = place(side, f.line, max(0, bisect_right(begins[n], side.real(f.line)) - 1))
            if key[0] is not None:
                groups[key][n].append(f)
    for n, h in enumerate(change.hunks):
        keys = {place(new, new.index(h.b + i), n) for i in range(0, max(1, len(h.new)), 3)} if h.new or change.status != "deleted" else set()
        if h.old and not h.new:
            keys = {place(old, old.index(h.a), n)}
        found = sg.rewrites(_code_rows(h.old), _code_rows(h.new))
        for i, key in enumerate(sorted(keys, key=str)):
            if key[0] is not None:
                groups[key][2].append(h)
                if i == 0:
                    groups[key][3].extend(found)
    made = frozenset(names - {f.name for f in old.funcs})

    def before(f):
        return Before(old.src.lang, f.name, frozenset(shape(old.src, f.a, f.b)), frozenset(calls(old.src, f.a, f.b)), made)

    had = {f.name for f in old.funcs} | {v for v in renamed.values() if v}
    out = []
    change.functions |= {name for name, _ in groups if name}
    for (name, _), (gone, came, spots, found) in groups.items():
        rows = sg.compare(gone, came)
        for s in rows:
            s.line = (old if s.kind.endswith("_removed") else new).real(s.line)
        rows += found
        if not rows:
            continue
        fn_new = next((f for f in new.funcs if f.name == name), None) if name else None
        fn_old = next((f for f in old.funcs if f.name == name or renamed.get(f.name) == name), None) if name else None
        fresh = change.status == "added" or change.before is not None and bool(name) and name not in had
        if fn_new:
            kept = {f.name for f in sg.facts(new.src, range(fn_new.line, fn_new.end + 1)) if f.kind in ("guard", "escape")}
            rows = [s for s in rows if not (s.kind in ("guard_removed", "escape_removed") and s.name in kept)]
        for s in rows:
            if fresh and s.kind in (*FIXES, "limit_added"):
                s.weight *= 0.1
        rows = sorted((s for s in rows if s.weight >= 1), key=lambda s: (-s.weight, s.line))
        if not rows:
            continue
        line = next((s.line for s in rows if s.line and not s.kind.endswith("_removed")), 0) or (new.real(fn_new.line) if fn_new else spots[0].b if spots else rows[0].line)
        out.append(Item(change.path, name, line, rows, sg.excerpt(sum((h.old for h in spots[:3]), []), sum((h.new for h in spots[:3]), [])), sum(len(h.old) + len(h.new) for h in spots), False, fresh,
                        old=before(fn_old) if fn_old and any(s.kind in FIXES and s.weight >= 4 for s in rows) else None, weak=[s.name for s in found if s.kind == "hardened"]))
    return out


def settle_moves(items: list, changes: list) -> None:
    """A guard that left one place and stands in another of the same change was perhaps only moved."""
    added, text = defaultdict(list), defaultdict(list)
    for it in items:
        for s in it.signals:
            if s.kind in ("guard_added", "check_added", "escape_added"):
                added[s.name].append(it)
    for c in changes:
        for h in c.hunks:
            for i, row in enumerate(h.new):
                if len(row.strip()) > 12:
                    text[row.strip()[:300]].append(f"{c.path}:{h.b + i}")
    removed = {c.path: [r.strip()[:300] for h in c.hunks for r in h.old if len(r.strip()) > 12] for c in changes}
    for it in items:
        for s in it.signals:
            if s.kind not in ("guard_removed", "check_removed", "escape_removed"):
                continue
            part = s.name if s.name != "if" else s.text.partition(": if ")[2][:60]
            line = next((r for r in removed.get(it.path, ()) if part in r and r in text), "")
            if line:
                s.weight *= 0.15
                s.text += f" (the same line now stands at {text[line][0]}: moved)"
            elif s.name != "if" and (other := [o for o in added.get(s.name, ()) if o is not it]):
                s.weight *= 0.6
                s.note = other[0].func
                s.text += f" (the same name is new in {other[0].path}:{other[0].line}: moved?)"
        it.signals.sort(key=lambda s: -s.weight)


def visited_by(changes: list) -> frozenset:
    return frozenset((c.path, name) for c in changes for name in c.functions)


# ── one version as a whole ───────────────────────────────────────────────────

class Version:
    """The source of one tree, indexed by name."""

    def __init__(self, texts: dict, notes=()):
        self.tree = Tree(texts, list(notes))
        self.funcs, self.by_name, self.by_call = [], defaultdict(list), defaultdict(list)
        self._shapes: dict = {}
        self._routes = None
        for path in sorted(texts):
            src = self.tree.src(path) if self.tree.lang(path) else None
            for f in functions(src) if src else ():
                row = (src, f)
                f.calls = frozenset(calls(src, f.a, f.b))
                self.funcs.append(row)
                self.by_name[f.name].append(row)
                for name in f.calls:
                    self.by_call[name].append(row)

    @staticmethod
    def of(repo: Repo, commit: Commit) -> "Version":
        texts, size, left = {}, 0, 0
        for path, entry in repo.files(commit.tree).items():
            if not (language(path) or _CONFIG.search(path)) or is_test(path) or foreign(path):
                continue
            try:
                data = repo.blob(entry, MAX_TEXT)
            except Spent:
                raise
            except GitError:
                left += 1
                continue
            size += len(data)
            if size > MAX_TREE_TEXT:
                left += 1
                continue
            texts[path] = decode(data)
        return Version(texts, [f"{left} files of the tree were not read (too large, missing or over the total limit)"] if left else ())

    def shape(self, row) -> set:
        key = id(row[1])
        if key not in self._shapes:
            self._shapes[key] = shape(row[0], row[1].a, row[1].b)
        return self._shapes[key]

    def find(self, path: str, name: str):
        """A function by file and name; when the file is gone, by its name if only one has it."""
        rows = self.by_name.get(name, ()) if name else ()
        here = [r for r in rows if r[0].name == path]
        return here[0] if here else rows[0] if len(rows) == 1 and path not in self.tree.texts else None

    @property
    def routes(self) -> list:
        if self._routes is None:
            self._routes = extract(self.tree).routes
        return self._routes

    def guarded(self, row) -> list:
        """Names of the guards inside a function, its decorators and the routes that name it as their handler."""
        src, f = row
        inner = [g.name for g in body_guards(src, f.a, f.b)] + [x.name for x in sg.facts(src, range(f.line, f.end + 1)) if x.kind == "guard"]
        return list(dict.fromkeys(inner + [g.name for r in self._handled(row) for g in r.effective]))

    def _handled(self, row) -> list:
        src, f = row
        out = []
        for r in self.routes:
            last = re.split(r"[.@:#]", r.handler.split("(")[0])[-1]
            if f.name and last == f.name and (r.file == src.name or len(self.by_name[f.name]) == 1) or r.file == src.name and f.line <= r.line <= f.end and (not f.name or f.line == r.line):
                out.append(r)
        return out

    def reach(self, path: str, name: str, line: int = 0, hops: int = 3) -> list:
        """Routes from which a function may be reached, by following names of calls back. A name that many functions have is not followed."""
        start = self.find(path, name)
        src = self.tree.src(path) if path in self.tree.texts and self.tree.lang(path) else None
        if start is None and src is not None:
            f = enclosing(functions(src), line)
            start = (src, f) if f else None
        direct = [(r, "the route itself changed") for r in self.routes if r.file == path and not name and r.line == line]
        out, seen, level = {id(r): (r, how) for r, how in direct}, set(), [(start, "")] if start else []
        for depth in range(hops + 1):
            after = []
            for row, trail in level:
                if (row[0].name, row[1].a) in seen:
                    continue
                seen.add((row[0].name, row[1].a))
                here = row[1].name or f"{row[0].name}:{row[1].line}"
                trail = f"{here} -> {trail}" if trail else here
                for r in self._handled(row):
                    out.setdefault(id(r), (r, trail if depth else "in its handler"))
                callers = self.by_call.get(row[1].name, ()) if row[1].name else ()
                if len(self.by_name[row[1].name]) <= 3 and len(callers) <= 40:
                    after += [(c, trail) for c in callers if c[1] is not row[1]]
            level = after[:200]
        return [{"route": f"{r.method} {r.path}", "at": f"{r.file}:{r.line}", "how": how, "guards": [g.name for g in r.effective][:5]} for r, how in list(out.values())[:12]]

    def siblings(self, item: Item, visited=frozenset(), most: int = 6) -> list:
        """Functions that still look like the one a fix changed, as it was before the fix, and lack what the fix added.
        ``visited``: ``(file, function)`` the same change also touched; its author repaired them in their own way or decided not to."""
        if not item.old:
            return []
        was, rows = item.old, {}
        mine = was.shape
        fixes = item.has(FIXES)
        kinds, added = {s.kind.partition("_")[0] for s in fixes}, {s.name for s in fixes if s.name != "if"}
        classes = {s.note for s in fixes if s.kind.startswith("check_") and s.name == "if"}
        weak = [rw for rw in sg.REWRITES if rw[0] in item.weak]
        if len(mine) >= 20:
            used = sorted((n for n in was.calls if 1 < len(self.by_call.get(n, ())) <= 300), key=lambda n: len(self.by_call[n]))[:4]
            near = Counter(id(r[1]) for n in used for r in self.by_call[n])
            for n in used:
                for r in self.by_call[n]:
                    if near[id(r[1])] >= min(2, len(used)):
                        rows[id(r[1])] = r
        out = []
        helpers = {n.rpartition(".")[2] for n in added}
        for row in list(rows.values())[:600]:
            other, g = row
            if other.lang != was.lang or other.name == item.path and (g.name == was.name or g.name in was.made) or g.name in helpers \
                    or (other.name, g.name) in visited:
                continue                                   # the function itself, one the fix made, or what the fix calls
            alike = likeness(mine, self.shape(row))
            if alike < (SIBLING_LIKENESS if added else CHECK_LIKENESS):
                continue
            have = sg.facts(other, range(g.line, g.end + 1))
            if {x.name for x in have} & added or "guard" in kinds and self.guarded(row) or "escape" in kinds and any(x.kind == "escape" for x in have) \
                    or classes & {x.note for x in have if x.kind == "check" and x.name == "if"} or not added and not classes:
                continue
            out.append({"at": f"{other.name}:{g.line}", "function": g.name, "likeness": round(alike, 2), "still": "", "lacks": sorted(added) or sorted("a check of " + sg.CHECK_TEXT.get(c, c) for c in classes)})
        for what, rx, _, _ in weak:                        # the same unsafe form elsewhere, whatever stands around it
            for path, text in self.tree.texts.items():
                if self.tree.lang(path) != was.lang or not rx.search(text):
                    continue
                for n, line in enumerate(lines_of(text), 1):
                    if len(line) < 500 and not _COMMENT.match(line) and rx.search(line):
                        g = enclosing(functions(self.tree.src(path)), n) if self.tree.src(path) else None
                        alike = likeness(mine, shape(self.tree.src(path), g.a, g.b)) if g else 0.0
                        out.append({"at": f"{path}:{n}", "function": g.name if g else "", "likeness": round(alike, 2), "lacks": [], "still": what})
                        if len(out) > 200:
                            break
        out.sort(key=lambda r: (-r["likeness"], r["at"]))
        return list({r["at"]: r for r in reversed(out)}.values())[::-1][:most]


# ── reading changes ──────────────────────────────────────────────────────────

class Reader:
    """File changes between trees of one clone."""

    def __init__(self, repo: Repo, only=()):
        self.repo, self.only = repo, tuple(only)
        self.skipped: Counter = Counter()

    def wanted(self, path: str) -> bool:
        return not self.only or any(w in path for w in self.only)

    def text(self, entry) -> str:
        return decode(self.repo.blob(entry, MAX_TEXT))

    def rows(self, old, new) -> list:
        """``(path, old path, old entry, new entry)`` with files that were only renamed put together."""
        rows = [r for r in self.repo.changes(old, new) if self.wanted(r[0])]
        gone = {a[1]: p for p, a, b in rows if b is None}
        came = {b[1]: p for p, a, b in rows if a is None}
        same = {came[o]: gone[o] for o in came.keys() & gone.keys()}
        left = [(p, a) for p, a, b in rows if b is None and p not in same.values() and language(p)]
        moved = {}
        new_files = [(p, b) for p, a, b in rows if a is None and p not in same and language(p)]
        if left and new_files and len(left) * len(new_files) <= 400:
            lines = {}
            for p, e in left + new_files:
                try:
                    lines[p] = {x.strip() for x in lines_of(self.text(e)) if len(x.strip()) > 4}
                except (Missing, TooBig):
                    lines[p] = set()
            for p, b in new_files:
                best = max(((2 * len(lines[p] & lines[q]) / (len(lines[p]) + len(lines[q]) or 1), q) for q, _ in left if q not in moved.values()), default=(0, ""))
                if best[0] >= 0.5:
                    moved[p] = best[1]
        before = {p: a for p, a, _ in rows}
        drop = set(same.values()) | set(moved.values())
        return [(p, moved.get(p, ""), before.get(moved.get(p, p)), b) for p, a, b in rows if p not in drop and p not in same]

    def change(self, path: str, was: str, a, b) -> Change:
        status = "added" if a is None else "deleted" if b is None else "renamed" if was else "changed"
        c = Change(path, was, [], "", "", (a[0] if a else 0, b[0] if b else 0), status)
        if b and b[0] >> 12 == 10:
            c.after = decode(self.repo.get(b[1], "blob", 5_000)[1])
            return c
        c.before, c.after = self.text(a), self.text(b)
        c.hunks = hunks(c.before, c.after)
        return c

    def changes(self, old, new) -> list:
        out = []
        for path, was, a, b in self.rows(old, new):
            if (a or b)[0] >> 12 == 14:
                self.skipped["submodules (only their commit id changed)"] += 1
            elif sg.LOCK.search(path):
                self.skipped["lock files"] += 1
            elif foreign(path) and not (b and b[0] >> 12 == 10):
                self.skipped["vendored, generated or text files"] += 1
            else:
                try:
                    out.append(self.change(path, was, a, b))
                except TooBig:
                    self.skipped[f"files over {MAX_TEXT:,} bytes"] += 1
                except Missing:
                    self.skipped["files whose content is not in this clone"] += 1
        return out


def fit_patch(changes: list, read) -> str:
    """Give the changes of a patch their full texts where the patch fits the files ``read(path)`` returns.
    Returns what that says about the tree: the patch is in it, is not in it, or neither."""
    found = Counter()
    for c in changes:
        text = read(c.path)
        if text is None:
            found["missing"] += 1
            continue
        rows = lines_of(text)
        for forward in (False, True):                    # first: is the new state there?
            have = [(h.old if forward else h.new, h.new if forward else h.old, h.a if forward else h.b, h) for h in c.hunks]
            spots, low = [], 0
            for body, _, at, h in have:
                want = h.before + body + h.after
                start = at - 1 - len(h.before)
                spot = next((s for d in range(0, 400) for s in dict.fromkeys((start + d, start - d)) if s >= low and want and rows[s:s + len(want)] == want), None)
                if spot is None:
                    break
                spots.append(spot + len(h.before))
                low = spot + len(h.before) + len(body)
            if len(spots) != len(have) or not have:
                continue
            other = list(rows)
            for (body, swap, _, _), s in reversed(list(zip(have, spots))):
                other[s:s + len(body)] = swap
            c.before, c.after = ("\n".join(rows), "\n".join(other)) if forward else ("\n".join(other), "\n".join(rows))
            c.hunks = hunks(c.before, c.after)
            found["absent" if forward else "present"] += 1
            break
        else:
            found["other"] += 1
    n = sum(found.values())
    said = {"present": "already in this tree", "absent": "not in this tree: it still has the old code", "other": "fit neither way", "missing": "not in this tree at all"}
    return "; ".join(f"{found[k]} of {n} files of the patch: {text}" for k, text in said.items() if found[k])


# ── history ──────────────────────────────────────────────────────────────────

@dataclass
class Fix:
    commit: Commit
    items: list
    files: int
    named: str = ""                 # word of the message that says what it is; empty for a quiet fix
    tests: list = field(default_factory=list)
    siblings: list = field(default_factory=list)
    visited: frozenset = frozenset()

    @property
    def score(self) -> float:
        rows = sorted((max(s.weight for s in it.has(FIXES)) + (2 if it.routes else 0) for it in self.items), reverse=True)
        subject = self.commit.subject.lower()
        return round(rows[0] + 0.25 * sum(rows[1:5]) + min(4, 2 * len(self.tests)) + (0 if self.named else 1) + bool(re.match(r"(?:hot)?fix|bug", subject)) - 3 * bool(re.match(r"feat|add|introduce|implement", subject))
                     - (self.files > 8) - 2 * (self.files > 30) + (2 if self.siblings else 0), 2)


@dataclass
class Mined:
    commits: int = 0
    first: str = ""
    last: str = ""
    fixes: list = field(default_factory=list)
    vanished: list = field(default_factory=list)
    reverted: list = field(default_factory=list)
    secrets: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    touched: dict = field(default_factory=dict)      # path -> commits whose change there has a signal


_REVERT = re.compile(r"This reverts commit ([0-9a-f]{7,64})")


def mine(reader: Reader, commits: list, now: Version, everything: dict, log=lambda text: None) -> Mined:
    """Signals of a run of commits, held against the tree ``now``. ``everything``: all files of that tree, for the secrets."""
    out = Mined(len(commits), commits[-1].day if commits else "", commits[0].day if commits else "")
    left = Counter()
    gain, loss, added, tests, sizes = [], [], [], defaultdict(list), {}
    touched, volume = defaultdict(list), 0
    started = time.monotonic()
    repo = reader.repo
    try:
        for n, commit in enumerate(commits):
            if n and n % 500 == 0:
                log(f"{n} of {len(commits)} commits read, {time.monotonic() - started:.0f} s")
            if len(commit.parents) > 1:
                left["merges (what they merged is read on its own)"] += 1
                continue
            try:
                parent = repo.commit(commit.parents[0]).tree if commit.parents else None
                rows = reader.rows(parent, commit.tree)
            except Missing:
                left["commits whose parent is not in this clone"] += 1
                continue
            if len(rows) > MAX_CHANGED:
                left[f"commits with more than {MAX_CHANGED} files"] += 1
                continue
            if parent is None and commit.id in repo.shallow:
                left["the commit where a shallow clone was cut"] += 1
                continue
            sizes[commit.id] = len(rows)
            for path, was, a, b in rows:
                if not b or b[0] >> 12 != 8 or sg.LOCK.search(path):
                    continue
                try:
                    c = reader.change(path, was, a, b)
                except TooBig:
                    left[f"files over {MAX_TEXT:,} bytes"] += 1
                    continue
                except Missing:
                    left["files whose content is not in this clone"] += 1
                    continue
                for h in c.hunks:
                    body = "\n".join(x[:MAX_LINE] for x in h.new)
                    if body and volume < MAX_ADDED:
                        added.append((commit, path, h.b, body))
                        volume += len(body)
                if foreign(path) or c.status == "added":
                    continue
                if is_test(path):
                    tests[commit.id] += [s for h in c.hunks for s in sg.tests(h.old, h.new, h.b) if s.kind == "test_added"]
                elif language(path) or _TEMPLATE.search(path):
                    left[f"changed places of a file beyond the first {MAX_HUNKS:,}"] += max(0, len(c.hunks) - MAX_HUNKS)
                    weight = screen(c)
                    if weight >= 4:
                        touched[path].append(commit)
                        gain.append((weight, commit, (path, was, a, b)))
    except Spent as exc:
        out.notes.append(f"{exc}: {n} of {len(commits)} commits were read, the older ones were not")
        out.commits = n
        out.last, out.first = commits[0].day, commits[max(0, n - 1)].day
        repo.deadline, repo.work = time.monotonic() + 120, max(repo.work, 2_000_000_000)     # enough to judge what was found
    if volume >= MAX_ADDED:
        out.notes.append(f"only the newest {MAX_ADDED:,} characters of added lines were searched for credentials")
    out.touched = {p: list(dict.fromkeys(c.short for c in cs))[:5] for p, cs in touched.items()}
    gain.sort(key=lambda g: (-g[0] - 2 * bool(tests.get(g[1].id)), -g[1].when))
    if len(gain) > MAX_DEEP:
        left[f"file changes with a weaker signal than the {MAX_DEEP} that were read in full"] += len(gain) - MAX_DEEP
    by_commit: OrderedDict = OrderedDict()
    for _, commit, row in gain[:MAX_DEEP]:
        by_commit.setdefault(commit.id, (commit, []))[1].append(row)
    try:
        for commit, rows in by_commit.values():
            changes = [reader.change(*row) for row in rows]
            items = [it for c in changes for it in examine(c)]
            settle_moves(items, changes)
            _judge(out, commit, items, tests.get(commit.id, []), sizes[commit.id], now, visited_by(changes))
        log("looking for credentials in the added lines")
        out.secrets = old_secrets(reader, added, everything)
    except Spent as exc:
        out.notes.append(f"{exc}: not everything that was found could be judged")
    out.fixes.sort(key=lambda f: (-f.score, -f.commit.when))
    for fix in out.fixes[:60]:
        for it in fix.items:
            it.routes = now.reach(it.path, it.func, it.line)
            if it.old:
                fix.siblings += [{**s, "of": f"{it.path}:{it.func}"} for s in now.siblings(it, fix.visited)]
    out.fixes.sort(key=lambda f: (-f.score, -f.commit.when))
    out.notes += [f"not read: {n} {what}" for what, n in left.most_common() if n]
    return out


def _judge(out: Mined, commit: Commit, items: list, tests: list, files: int, now: Version, visited: frozenset) -> None:
    revert = _REVERT.search(commit.message) or re.match(r"Revert\b", commit.subject)
    lost = [(it, s) for it in items for s in it.has(LOSSES) if s.weight >= 4]
    if revert and lost:
        out.reverted.append({"commit": commit.short, "date": commit.day, "subject": sg.safe_text(commit.subject, 160), "reverts": revert[1][:12] if revert.re is _REVERT else "",
                             "what": [f"{it.path}:{it.func or it.line}: {sg.safe_text(s.text)}" for it, s in lost[:5]]})
    for it, s in lost:
        row = now.find(it.path, it.func) if s.kind == "guard_removed" else None
        if row is None or now.guarded(row) or s.note and (s.note in row[1].calls or any(c[1].name == s.note for c in now.by_call.get(it.func, ()))):
            continue                                       # gone with its function, replaced, or moved one call up or down
        if any(now.guarded(below) for n in sorted(row[1].calls)[:80] if len(now.by_name.get(n, ())) == 1 for below in now.by_name[n] if below[1] is not row[1]):
            continue                                       # what it calls asks today
        last = s.name.rpartition(".")[2]
        if any(v["commit"] == commit.short and v["at"] == f"{row[0].name}:{row[1].line}" for v in out.vanished):
            continue
        out.vanished.append({"commit": commit.short, "date": commit.day, "subject": sg.safe_text(commit.subject, 160), "name": s.name, "what": sg.safe_text(s.text), "function": it.func,
                             "at": f"{row[0].name}:{row[1].line}", "still_defined": last in now.by_name or last in now.by_call,
                             "routes": now.reach(row[0].name, it.func, row[1].line)})
    good = [it for it in items if any(s.weight >= 5 for s in it.has(FIXES)) and it.lines <= 200]
    if good and not revert:
        word = sg.NAMED.search(commit.message)
        out.fixes.append(Fix(commit, sorted(good, key=lambda i: -i.score)[:8], files, word[0].lower() if word else "", [s.name for s in tests][:6], [], visited))


def old_secrets(reader: Reader, added: list, everything: dict) -> list:
    """Credential-shaped values that commits added and the present tree no longer holds. The value itself is never returned."""
    hits: dict = {}
    batch, size = [], 0
    for n, row in enumerate([*added, None]):
        if row is None or size + len(row[3]) > SECRET_CHUNK and batch:
            _scan(batch, hits)
            batch, size = [], 0
            reader.repo.spend(0)
        if row:
            batch.append(row)
            size += len(row[3]) + 1
    if not hits:
        return []
    for entry in everything.values():
        try:
            data = reader.repo.blob(entry, MAX_TEXT)
        except Spent:
            raise
        except GitError:
            continue
        for key in [k for k, h in hits.items() if h["value"] and h["value"].encode() in data]:
            del hits[key]
        if not hits:
            break
    out = [{**{k: v for k, v in h.items() if k not in ("value", "when")}, "looked_up": bool(h["value"])} for h in hits.values()]
    return sorted(out, key=lambda h: (h["test"], h["date"], h["file"]))


def _scan(batch: list, hits: dict) -> None:
    starts, at = [], 1
    for row in batch:
        starts.append(at)
        at += row[3].count("\n") + 1
    text = "\n".join(row[3] for row in batch)
    lines = None
    for s in scan_secrets(text):
        lines = lines or text.split("\n")
        line = s.detail["line"]
        n = next(i for i in range(len(starts) - 1, -1, -1) if starts[i] <= line)
        commit, path, first, _ = batch[n]
        value = "\n".join(lines[line - 1:line + 100])[s.detail["column"] - 1:][:s.detail["length"]]
        if not hashlib.sha256(value.encode()).hexdigest().startswith(s.detail["fingerprint"]):
            value = ""                                 # decoded before it was hashed: it cannot be looked up in the tree
        elif len(value) < 8:                           # so short that it stands somewhere by accident: look for it with what is around it
            at = s.detail["column"] - 1
            value = lines[line - 1][max(0, at - 16):at + len(value) + 4]
        row = hits.get(s.detail["fingerprint"])
        if row is None or commit.when <= row["when"]:
            hits[s.detail["fingerprint"]] = {
                "rule": s.detail["rule"], "title": s.title, "redacted": s.evidence, "fingerprint": s.detail["fingerprint"], "commit": commit.short, "date": commit.day, "when": commit.when,
                "file": path, "line": first + line - starts[n], "test": is_test(path), "commits": (row["commits"] if row else 0) + 1, "value": value}
        else:
            row["commits"] += 1
