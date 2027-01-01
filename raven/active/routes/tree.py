"""The source tree as data: bounded, read only, symbolic links never followed."""
from __future__ import annotations

import os
import posixpath
import re
from pathlib import Path

from ...analyzers.base import clip
from .lex import Src

MAX_FILES = 20_000
MAX_ENTRIES = 400_000               # directory entries looked at
MAX_FILE_BYTES = 1_500_000
MAX_TOTAL_BYTES = 80_000_000
MAX_LEXED = 30_000_000              # characters turned into tokens

_EXT = {".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "js", ".ts": "js", ".mts": "js", ".cts": "js", ".tsx": "js", ".py": "py", ".rb": "rb",
        ".php": "php", ".java": "java", ".kt": "java", ".cs": "cs", ".go": "go", ".rs": "rs"}
_CONFIG = re.compile(r"(?:^|/)(?:application[\w.-]*\.(?:properties|ya?ml)|next\.config\.\w+|security\.ya?ml|routes\.ya?ml|package\.json|web\.xml)$")
_NEVER = frozenset("node_modules bower_components vendor .git .hg .svn __pycache__ .venv venv site-packages .tox .mypy_cache .gradle .idea .next "
                   ".nuxt .svelte-kit .turbo .yarn .terraform Pods DerivedData obj".split())
_BUILT = frozenset("dist build out target coverage".split())
_SOURCE = frozenset("src app pages routes controllers lib packages".split())
_TESTS = re.compile(r"(?:^|/)(?:tests?|__tests__|__mocks__|spec|specs|e2e|fixtures|testdata|mocks?|cypress|[\w.-]+[.-]tests?|src/test|(?-i:[\w.-]*[a-z]Tests))/|"
                    r"(?:[._-](?:test|spec|e2e|stories)\.\w+|_test\.go|(?:^|/)(?:test_\w+|conftest)\.py|(?-i:[a-z\d]Tests?)\.(?:java|kt|cs|php)|_(?:spec|test)\.rb|\.d\.[mc]?ts|\.min\.js)$", re.I)


_CONST = r"""=\s{0,9}["'`]/|(?i:path|prefix|base|route|api|version)\w{0,40}\s{0,9}(?::\s{0,9}\w{1,40}\s{0,9})?=\s{0,9}["'`]"""


class TreeError(ValueError):
    """The path holds no source the tool can read."""


class Tree:
    """``texts`` maps a path relative to the top folder to the file's text; :meth:`src` gives its tokens."""

    def __init__(self, texts: dict, notes: list = ()):
        self.texts, self.notes = texts, list(notes)
        self._src: dict = {}
        self._lexed = self._left_out = 0
        self._const: dict = {}
        self._py: dict = None
        self.cache: dict = {}                        # for the extractors

    def lang(self, name: str) -> str:
        return _EXT.get(posixpath.splitext(name)[1].lower(), "")

    def src(self, name: str):
        """Tokens of a file, or None when there is no such file or the token budget is spent."""
        if name not in self._src:
            text, lang = self.texts.get(name), self.lang(name)
            if text is None or not lang:
                return None
            if self._lexed + len(text) > MAX_LEXED:
                self._left_out += 1
                self._src[name] = None
            else:
                self._lexed += len(text)
                self._src[name] = Src(name, text, lang)
        return self._src[name]

    def find(self, lang: str, hint: str = ""):
        """Files of a language whose text matches the regular expression ``hint``."""
        rx = re.compile(hint) if hint else None
        for name in sorted(self.texts):
            if self.lang(name) == lang and (rx is None or rx.search(self.texts[name])):
                src = self.src(name)
                if src is not None:
                    yield src

    def config(self, pattern: str):
        rx = re.compile(pattern)
        return [(n, t) for n, t in sorted(self.texts.items()) if not self.lang(n) and rx.search(n)]

    def done(self) -> list:
        return self.notes + ([f"{self._left_out} files not analysed: the limit of {MAX_LEXED:,} characters was reached"] if self._left_out else [])

    # ── string constants ─────────────────────────────────────────────────────

    def constants(self, src) -> dict:
        """``{name: text}`` of names assigned exactly one string in this file."""
        if src.name not in self._const:
            out: dict = {}
            t, k = src.t, src.k
            self._const[src.name] = out              # a self-reference finds what is known so far
            for i in range(1, src.n):
                if t[i] not in ("=", ":=", "+=") or k[i] != "p" or k[i - 1] != "i" or src.lang != "go" and src.up[i] >= 0 and t[src.up[i]] in "([":
                    continue
                j, value = i - 1, None
                if t[j - 1] == ":" and k[j - 2] == "i":      # const X: string = "..."
                    j -= 2
                elif src.lang == "rs" and ":" in t[j - 4:j]:
                    j = next(x for x in range(j, j - 5, -1) if t[x] == ":") - 1
                if t[i] == "+=":
                    pass
                elif k[i + 1] == "s" and (src.first[i + 2] or t[i + 2] in (";", ",", ")", "}")):
                    value = t[i + 1]
                elif k[i + 1] in "sd" or t[i + 1] in ("(", "&") or k[i + 1] == "i" and t[i + 2] in ("+", "."):
                    stop = i + 1
                    while stop < min(src.n, i + 40) and t[stop] not in (";", ",") and not (stop > i + 1 and src.first[stop]):
                        stop = src.m[stop] + 1 if src.m[stop] > stop else stop + 1
                    value = self.string(src, i + 1, stop) if stop < i + 40 else None
                if len(out) < 20_000:
                    out[t[j]] = None if t[j] in out and out[t[j]] != value else value
        return self._const[src.name]

    def shared(self, lang: str) -> dict:
        """Path-like constants of all files, where the name has one value in the project."""
        key = "*" + lang
        if key not in self._const:
            out: dict = {}
            self._const[key] = out                   # constants may refer to each other
            for src in self.find(lang, _CONST):
                for name, value in self.constants(src).items():
                    out[name] = None if name in out and out[name] != value else value
        return self._const[key]

    def _lookup(self, src, name: str):
        last = name.rpartition(".")[2].rpartition("$")[2]
        value = self.constants(src).get(last)
        if value is None and last not in self.constants(src):
            value = self.shared(src.lang).get(last) if "." in name or last.isupper() or "_" in last or last.endswith(("Prefix", "Path", "Base")) else None
        return value

    def string(self, src, a: int, b: int, depth: int = 0):
        """Value of a constant string expression in tokens ``a`` to ``b``, or None."""
        t, k = src.t, src.k
        while t[a] == "(" and src.m[a] == b - 1 and a < b:
            a, b = a + 1, b - 1
        if a >= b or depth > 6 or b - a > 60:
            return None
        if b - a == 1 and k[a] in "sy":
            return t[a]
        pieces = src.split(a, b, "." if src.lang == "php" else "+")
        if len(pieces) > 1:
            got = [self.string(src, x, y, depth + 1) for x, y in pieces]
            return None if None in got else "".join(got)[:4000]
        if all(k[i] in "sd" for i in range(a, b)):         # Python joins neighbours
            out = []
            for i in range(a, b):
                for kind, text in src.parts.get(i, [("s", t[i])]):
                    if kind == "e":
                        text = self._lookup(src, text) if re.fullmatch(r"\$?[\w.]{1,100}", text) else None
                    if text is None:
                        return None
                    out.append(text)
            return "".join(out)[:4000]
        if t[a] == "&" and src.lang == "rs":
            return self.string(src, a + 1, b, depth + 1)
        name, j = src.dotted(a)
        return self._lookup(src, name) if name and j == b else None

    # ── names ────────────────────────────────────────────────────────────────

    def python_module(self, dotted: str, near: str = ""):
        """File of a Python module. The one closest to ``near`` wins when several folders hold the same package."""
        if self._py is None:
            self._py = {}
            for name in self.texts:
                if name.endswith(".py"):
                    parts = name[:-3].removesuffix("/__init__").split("/")
                    for i in range(max(0, len(parts) - 6), len(parts)):
                        self._py.setdefault(".".join(parts[i:]), []).append(name)
        rows = self._py.get(dotted)
        if not rows:
            return None
        return min(rows[:200], key=lambda n: (-len(os.path.commonprefix([n, near])), len(n)))


def read_tree(path: str, everything: bool = False) -> Tree:
    """Read a folder or one file. Dependencies, build output and (unless ``everything``) tests are left out."""
    top = Path(path).expanduser().resolve()
    if not top.exists():
        raise TreeError("path does not exist: " + clip(path, 200))
    texts: dict = {}
    notes: list = []
    big, tests, total, full, entries = [], 0, 0, 0, 0

    def add(f: Path, name: str) -> None:
        nonlocal total, full
        try:
            size = f.stat().st_size
            if size > MAX_FILE_BYTES:
                big.append(name)
            elif len(texts) >= MAX_FILES or total + size > MAX_TOTAL_BYTES:
                full += 1
            else:
                texts[name] = f.read_text(encoding="utf-8", errors="replace")
                total += size
        except OSError as exc:
            notes.append(f"not readable: {clip(name, 200)} ({exc.strerror})")

    if top.is_file():
        add(top, top.name)
    else:
        for folder, dirs, names in os.walk(top):
            rel = Path(folder).relative_to(top).as_posix()
            rel = "" if rel == "." else rel + "/"
            inside = bool(_SOURCE & set(rel.split("/")))
            entries += len(names) + len(dirs)
            if entries > MAX_ENTRIES:
                notes.append(f"stopped after {MAX_ENTRIES:,} directory entries: the rest was not read")
                break
            keep = []
            for d in sorted(dirs):
                if d in _NEVER or d in _BUILT and not inside or os.path.islink(os.path.join(folder, d)):
                    continue
                if not everything and _TESTS.search(rel + d + "/"):
                    tests += 1
                    continue
                keep.append(d)
            dirs[:] = keep
            for name in sorted(names):
                full_name = rel + name
                if os.path.splitext(name)[1].lower() not in _EXT and not _CONFIG.search(full_name):
                    continue
                f = Path(folder) / name
                if f.is_symlink() or not f.is_file():
                    continue
                if not everything and _TESTS.search(full_name):
                    tests += 1
                    continue
                add(f, full_name)
    if not any(os.path.splitext(n)[1].lower() in _EXT for n in texts):
        raise TreeError("no supported source file under " + clip(path, 200))
    if big:
        notes.append(f"{len(big)} files over {MAX_FILE_BYTES:,} bytes not read: " + clip(", ".join(big), 300))
    if full:
        notes.append(f"{full} files not read: the limit of {MAX_FILES:,} files or {MAX_TOTAL_BYTES:,} bytes was reached")
    if tests:
        notes.append(f"{tests} test files or folders left out (use everything to include them)")
    return Tree(texts, notes)
