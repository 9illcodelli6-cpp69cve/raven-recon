"""Load Solidity sources (text, multi-file formats or a local folder) and link them together."""
from __future__ import annotations

import json
import os
import posixpath
import re
from pathlib import Path

from ...analyzers.base import clip
from ...analyzers.solidity_lint import SolContract, SolFile, SolStateVar, parse_solidity
from .syntax import call_args, parse_body

MAX_FILES = 1500
MAX_FILE_CHARS = 1_500_000
MAX_TOTAL_CHARS = 24_000_000

_MARKER = re.compile(r"^[ \t]*//+[ \t]*(?:File|Source)[ \t]*:?[ \t]+([^\s,]{1,300}\.sol)\b[^\n]*$", re.M | re.I)
_SKIP_DIR = re.compile(r"(?:^|/)(?:tests?[-_]?\w*|mocks?|scripts?|certora|echidna|medusa|halmos|kontrol|harness(?:es)?|out|artifacts|cache|coverage|broadcast|\.[^/]+)/", re.I)
_SKIP_FILE = re.compile(r"(?:\.[ts]\.sol|(?:^|/)Mock[A-Z0-9_]\w*\.sol|(?:Mock|Test|Tester|Harness)\.sol)$")
_VENDOR = re.compile(r"(?:^|/)node_modules/|^lib/|(?:^|/)(?:@openzeppelin|openzeppelin-\w|openzeppelin/|@chainlink|@rari-capital|solmate|"
                     r"solady|forge-std|ds-test|hardhat|@prb|prb-math)", re.I)


class SourceError(ValueError):
    """The input holds no Solidity the tool can read."""


# ── input formats ────────────────────────────────────────────────────────────

def split_sources(text: str, default: str = "input.sol") -> dict:
    """``{path: source}`` from one source, a ``// File: path`` concatenation, a standard-json
    input, an Etherscan ``SourceCode`` value or an Etherscan ``getsourcecode`` answer."""
    stripped = text.lstrip("\ufeff \t\r\n")
    if stripped.startswith("{"):
        return _from_json(stripped, 0)
    marks = list(_MARKER.finditer(text))
    if not marks:
        return {default: text}
    out: dict = {}
    if text[:marks[0].start()].strip() and re.search(r"\b(?:contract|library|interface)\s+\w", text[:marks[0].start()]):
        out[default] = text[:marks[0].start()]
    for a, b in zip(marks, [*marks[1:], None]):
        body = text[a.end():b.start() if b else len(text)]
        name = a.group(1)
        out[name] = out.get(name, "") + body
    return out


def _from_json(text: str, depth: int) -> dict:
    if text.startswith("{{") and text.rstrip().endswith("}}"):
        text = text.strip()[1:-1]              # Etherscan wraps standard-json in a second pair of braces
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        raise SourceError("the input starts like JSON but is not valid JSON") from None
    result = doc.get("result") if isinstance(doc, dict) else None
    if isinstance(result, list) and depth == 0:
        out: dict = {}
        for row in result[:50]:
            code = row.get("SourceCode") if isinstance(row, dict) else None
            if isinstance(code, str) and code.strip():
                name = re.sub(r"\W", "", str(row.get("ContractName") or "")) or "input"
                out.update(_from_json(code.strip(), 1) if code.lstrip().startswith("{")
                           else split_sources(code, name + ".sol"))
        if out:
            return out
    sources = doc.get("sources", doc) if isinstance(doc, dict) else {}
    out = {}
    for path, item in sources.items() if isinstance(sources, dict) else ():
        code = item.get("content") if isinstance(item, dict) else item
        if isinstance(code, str) and str(path).endswith(".sol"):
            out[str(path)] = code
    if not out:
        raise SourceError("no Solidity source found in the JSON (expected sources.<path>.content)")
    return out


def _remappings(root: Path) -> list:
    """``(prefix, target)`` pairs from remappings.txt and foundry.toml, longest prefix first."""
    text = ""
    for name in ("remappings.txt", "foundry.toml"):
        f = root / name
        if f.is_file() and f.stat().st_size < 200_000:
            text += f.read_text(encoding="utf-8", errors="replace") + "\n"
    pairs = re.findall(r"^[ \t\"'\[]*(?:[^\s:=\"']{1,200}:)?([@\w./-]{1,200})=([@\w./-]{1,300})", text, re.M)
    return sorted(((a, b) for a, b in pairs if "/" in a or "/" in b), key=lambda p: -len(p[0]))


def read_path(path: str, everything: bool = False) -> tuple:
    """Read a ``.sol`` file or a project folder: ``(files, notes, analysed names)``.

    Library, test, mock and build folders are not analysed unless ``everything`` is set, but a
    library file that analysed code imports is read, because its modifiers and internal
    functions matter. Nothing outside the given folder is opened.
    """
    top = Path(path).expanduser().resolve()
    if not top.exists():
        raise SourceError("path does not exist: " + clip(path, 200))
    files: dict = {}
    notes: list = []
    total = 0

    def add(f: Path, name: str) -> bool:
        nonlocal total
        if name in files:
            return True
        if len(files) >= MAX_FILES or total >= MAX_TOTAL_CHARS or f.stat().st_size > MAX_FILE_CHARS:
            notes.append("not read (size or file limit): " + clip(name, 200))
            return False
        files[name] = f.read_text(encoding="utf-8", errors="replace")
        total += len(files[name])
        return True

    if top.is_file():
        root = next((p for p in list(top.parents)[:6] if (p / "foundry.toml").is_file() or (p / "package.json").is_file()
                     or (p / "remappings.txt").is_file()), top.parent)
        add(top, top.relative_to(root).as_posix())
    else:
        root = top
        for folder, dirs, names in os.walk(top):
            rel = Path(folder).relative_to(top).as_posix()
            rel = "" if rel == "." else rel + "/"
            dirs[:] = sorted(d for d in dirs if d not in ("node_modules", ".git") and (
                everything or not (_SKIP_DIR.search(rel + d + "/") or (not rel and d == "lib"))))
            for name in sorted(names):
                f = Path(folder) / name
                if name.endswith(".sol") and not f.is_symlink() and (everything or not _SKIP_FILE.search(rel + name)):
                    add(f, rel + name)
    if not files:
        raise SourceError("no .sol file to analyse under " + clip(path, 200))
    wanted = list(files)
    maps = _remappings(root)
    libs = sorted(p for p in (root / "lib").iterdir() if p.is_dir())[:100] if (root / "lib").is_dir() else []
    queue = list(files)
    missing = set()
    while queue:
        name = queue.pop()
        for target in re.findall(r"\bimport\b[^;\"']{0,3000}[\"']([^\"'\n]{1,300}\.sol)[\"']", files[name]):
            cands = [posixpath.normpath(posixpath.join(posixpath.dirname(name), target))] if target[0] == "." else [
                *(b + target[len(a):] for a, b in maps if target.startswith(a)), target, "node_modules/" + target]
            if target[0] != ".":
                head, _, rest = target.partition("/")
                for lib in libs:
                    if lib.name in head or head.lstrip("@") in lib.name:
                        cands += [f"lib/{lib.name}/{mid}{rest}" for mid in ("", "src/", "contracts/")]
            for cand in cands:
                f = (root / cand).resolve()
                if f.is_file() and f.is_relative_to(root):
                    rel = f.relative_to(root).as_posix()
                    if rel not in files and add(f, rel):
                        queue.append(rel)
                    break
            else:
                missing.add(target)
    if missing:
        notes.append("imports not found locally (their modifiers are judged by name): " + clip(", ".join(sorted(missing)), 600))
    return files, notes, wanted


# ── linked project ───────────────────────────────────────────────────────────

_BOUND = re.compile(r"(\^|~|>=|<=|>|<|=)?\s{0,4}v?(\d{1,4})\.(\d{1,4})(?:\.(\d{1,4}))?")
_OLD = re.compile(r" throw ; | (?:sha3|suicide) \( | block \. blockhash | call \. value \( ")


def newest_compiler(pragma: str, tokens: list) -> tuple:
    """Newest ``(major, minor)`` the pragma admits. Without an upper bound it is a current one, unless the code uses
    constructs that no current compiler accepts."""
    tops = []
    for part in pragma[:300].split("||"):
        caps = []
        for op, major, minor, patch in _BOUND.findall(part):
            v = int(major), int(minor)
            if op == "<" and not int(patch or 0):
                v = v[0], v[1] - 1
            if op not in (">", ">="):
                caps.append(v)
        tops.append(min(caps, default=(9, 0)))
    top = max(tops, default=(9, 0))
    return (0, 4) if top > (0, 8) and _OLD.search(" ".join(tokens)) else top


class Unit:
    """One source file."""

    def __init__(self, name: str, sf: SolFile, vendor: bool, skip: bool):
        self.name, self.sf, self.lex, self.vendor, self.skip = name, sf, sf._lex, vendor, skip
        newest = newest_compiler(sf.solidity_pragma, self.lex.texts)
        self.wraps, self.legacy = newest < (0, 8), newest < (0, 5)       # arithmetic wraps; 0.4 language rules
        self.imports: list = []
        self.contracts: list = []
        self.structs: dict = {}
        self.enums: dict = {}                   # name -> first member (value zero)
        self.borrowed: set = set()             # functions this file runs by delegatecall: x.delegatecall(abi.encodeCall(I.f, ...))
        self.value_types: dict = {}            # type Id is bytes32
        self.data_types: set = set()           # type names used with a data location: structs, not contracts
        x, m, kinds = self.lex.texts, self.lex.match, self.lex.kinds
        loose = []                             # file-level constants
        i = 0
        while i < self.lex.count:
            if x[i] == "constant" and kinds[i + 1] == "i" and x[i + 2] == "=":
                line, col = self.lex.line_col(i + 1)
                loose.append(SolStateVar(name=x[i + 1], type=x[i - 1], visibility="internal", mutability="constant", has_initializer=True, line=line, col=col, token=i + 1))
            i = m[i] + 1 if m[i] > i else i + 1
        self.constants = Contract(SolContract(name="", kind="library", state_vars=loose), self)
        for i, t in enumerate(x[:self.lex.count]):
            if t in ("memory", "calldata", "storage") and kinds[i - 1] == "i":
                self.data_types.add(x[i - 1])
            if t == "delegatecall" and x[i + 1] == "(":
                self.borrowed |= {x[j + 2] for j in range(i + 2, min(m[i + 1], i + 40)) if x[j + 1] == "." and (x[j - 2:j] == ["encodeCall", "("] or x[j + 3:j + 5] == [".", "selector"])}
            if t == "type" and x[i + 2] == "is" and x[i + 4] == ";":
                self.value_types[x[i + 1]] = x[i + 3]
            if t in ("struct", "enum") and kinds[i + 1] == "i" and x[i + 2] == "{" and m[i + 2] > i:
                if t == "enum":
                    self.enums[x[i + 1]] = x[i + 3]
                else:
                    self.structs.setdefault(x[i + 1], self._fields(i + 3, m[i + 2]))

    def _fields(self, i: int, end: int) -> dict:
        x, m = self.lex.texts, self.lex.match
        out: dict = {}
        a = i
        while i < end:
            if x[i] == ";":
                if i - 1 > a:
                    out[x[i - 1]] = self.lex.excerpt(a, i - 2, 64)
                a = i + 1
            elif m[i] > i:
                i = m[i]
            i += 1
        return out

    def line(self, tok: int) -> int:
        return self.lex.line_col(tok)[0]


class Contract:
    """A contract with resolved bases. ``linear`` is the C3 order, most derived first."""

    def __init__(self, sol, unit: Unit):
        self.sol, self.unit, self.name, self.kind = sol, unit, sol.name, sol.kind
        self.bases: list = []
        self.missing: list = []                # base names whose source is not available
        self.linear: list = [self]

    def __repr__(self):
        return f"<{self.kind} {self.name}>"


class Project:
    def __init__(self, files: dict, *, wanted=None, everything: bool = False):
        self.units: dict = {}
        self.notes: list = []
        self._bodies: dict = {}
        self.summaries: dict = {}              # filled by flow.Model.view_tags
        total = 0
        vendor_only = all(_VENDOR.search(n) for n in files)
        for name, text in files.items():
            total += len(text)
            if len(self.units) >= MAX_FILES or total > MAX_TOTAL_CHARS or len(text) > MAX_FILE_CHARS:
                self.notes.append("not read (size or file limit): " + clip(name, 200))
                continue
            sf = parse_solidity(text, filename=name)
            skip = not everything and bool(_SKIP_DIR.search(name) or _SKIP_FILE.search(name))
            if wanted is not None:
                skip = name not in wanted
            self.units[name] = Unit(name, sf, bool(_VENDOR.search(name)) and not vendor_only and not everything, skip)
            self.notes += [f"{name}: {n}" for n in sf.notes[:5]]
        if self.units and all(u.skip or u.vendor for u in self.units.values()):
            for u in self.units.values():
                u.skip = u.vendor = False
        self.by_name: dict = {}
        for u in self.units.values():
            u.imports = [t for t in (self._import(u, i.path) for i in u.sf.imports) if t]
            for sol in u.sf.contracts:
                c = Contract(sol, u)
                u.contracts.append(c)
                self.by_name.setdefault(c.name, []).append(c)
        self._scopes = {}
        for c in self.contracts():
            for base in c.sol.bases:
                b = self.find(base, c.unit)
                if b is None or b is c:
                    c.missing.append(base)
                else:
                    c.bases.append(b)
        done: dict = {}
        for c in self.contracts():
            c.linear = self._linearise(c, done, 0)
        self.children = {id(b) for c in self.contracts() for b in c.linear[1:]}
        self.value_types = {k: v for u in self.units.values() for k, v in u.value_types.items()}
        self.borrowed = {name for u in self.units.values() for name in u.borrowed}
        self.free = {f.name: (u, f) for u in self.units.values() for f in u.sf.free_functions}

    def contracts(self) -> list:
        return [c for u in self.units.values() for c in u.contracts]

    def _import(self, unit: Unit, path: str):
        if path.startswith("."):
            full = posixpath.normpath(posixpath.join(posixpath.dirname(unit.name), path))
            if full in self.units:
                return self.units[full]
        if path in self.units:
            return self.units[path]
        tail = path.lstrip("./").split("/")
        # A remapped or flattened path: the longest common tail wins, the file name must match.
        best, score = None, 0
        for name, u in self.units.items():
            parts = name.split("/")
            n = 0
            while n < min(len(parts), len(tail)) and parts[-1 - n] == tail[-1 - n]:
                n += 1
            if n > score and u is not unit:
                best, score = u, n
        return best

    def _scope(self, unit: Unit) -> list:
        if unit.name not in self._scopes:
            seen, queue = {unit.name: unit}, [unit]
            while queue:
                for t in queue.pop(0).imports:
                    if t.name not in seen:
                        seen[t.name] = t
                        queue.append(t)
            self._scopes[unit.name] = {u.name: n for n, u in enumerate(seen.values())}
        return self._scopes[unit.name]

    def find(self, name: str, unit: Unit):
        """Contract called ``name`` as seen from ``unit``: own file, imports, then anywhere."""
        rows = self.by_name.get(name.rpartition(".")[2])
        if not rows:
            return None
        if len(rows) == 1:
            return rows[0]
        order = self._scope(unit)
        return min(rows, key=lambda c: order.get(c.unit.name, 10 ** 6))

    def constant(self, name: str, unit: Unit):
        """``(variable, holder)`` of a file-level constant as seen from ``unit``."""
        hits = [(v, u.constants) for u in self.units.values() for v in u.constants.sol.state_vars if v.name == name]
        if len(hits) > 1:
            order = self._scope(unit)
            return min(hits, key=lambda h: order.get(h[1].unit.name, 10 ** 6))
        return hits[0] if hits else None

    def struct(self, name: str, unit: Unit) -> dict:
        name = name.rpartition(".")[2]
        if name in unit.structs:
            return unit.structs[name]
        hits = [u for u in self.units.values() if name in u.structs]
        if not hits:
            return {}
        order = self._scope(unit) if len(hits) > 1 else {}
        return min(hits, key=lambda u: order.get(u.name, 10 ** 6)).structs[name]

    def _linearise(self, c: Contract, done: dict, depth: int) -> list:
        if id(c) in done:
            return done[id(c)]
        done[id(c)] = [c]                      # a cycle sees only the contract itself
        if depth > 60:
            return [c]
        seqs = [list(self._linearise(b, done, depth + 1)) for b in reversed(c.bases)] + [list(reversed(c.bases))]
        out = [c]
        while any(seqs):
            seqs = [s for s in seqs if s]
            head = next((s[0] for s in seqs if not any(s[0] in t[1:] for t in seqs)), None)
            if head is None:                   # not linearisable: keep a stable order
                head = seqs[0][0]
            out.append(head)
            seqs = [[x for x in s if x is not head] for s in seqs]
        done[id(c)] = out
        return out

    def body(self, unit: Unit, item) -> list:
        key = (unit.name, item.body_start)
        if key not in self._bodies:
            self._bodies[key] = parse_body(unit.lex, item.body_start, item.body_end) if item.has_body else []
        return self._bodies[key]


def invocations(unit: Unit, fn) -> list:
    """``(name, argument expressions, token)`` for each modifier or base constructor in a header."""
    lex = unit.lex
    x, m = lex.texts, lex.match
    i = m[fn.header_start + (1 if x[fn.header_start + 1] == "(" else 2)] + 1
    left = list(fn.modifiers)
    out = []
    while left and 0 < i < fn.body_start:
        t = x[i]
        if t in ("returns", "override") and m[i + 1] > i:
            i = m[i + 1]
        elif t == left[0].split(".")[0]:
            at = i
            i += 2 * left[0].count(".")
            args = call_args(lex, i + 1) if x[i + 1] == "(" and m[i + 1] > i else []
            out.append((left.pop(0), args, at))
            if x[i + 1] == "(" and m[i + 1] > i:
                i = m[i + 1]
        i += 1
    return out
