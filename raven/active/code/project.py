"""The source folder: files read with limits, parsed when needed, and names resolved across files."""
from __future__ import annotations

import os
import posixpath
import re
import stat
import time
from collections import Counter, OrderedDict
from pathlib import Path

from ...analyzers.base import clip
from . import ir, jsfront, phpfront, pyfront

MAX_FILES = 20_000
MAX_ENTRIES = 400_000
MAX_FILE_BYTES = 1_500_000
MAX_TOTAL_BYTES = 80_000_000
MAX_KEPT = 9_000_000                # characters of source whose trees stay in memory
MAX_BY_NAME = 3                     # targets of a call that is only known by its name

LANG = {".py": "py", ".php": "php", ".phtml": "php", ".inc": "php", ".module": "php", ".install": "php", ".theme": "php", ".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "js",
        ".ts": "js", ".tsx": "js", ".mts": "js", ".cts": "js", ".vue": "js", ".svelte": "js"}
_OTHER = {".rb": "Ruby", ".java": "Java", ".kt": "Kotlin", ".cs": "C#", ".go": "Go", ".rs": "Rust", ".erb": "ERB templates", ".twig": "Twig templates", ".jinja": "Jinja templates", ".jinja2": "Jinja templates",
          ".j2": "Jinja templates", ".html": "HTML or template files", ".htm": "HTML or template files", ".ejs": "EJS templates", ".hbs": "Handlebars templates", ".pug": "Pug templates", ".mako": "Mako templates",
          ".tpl": "Smarty or other templates", ".ctp": "CakePHP templates", ".pyx": "Cython", ".c": "C", ".cpp": "C++", ".scala": "Scala", ".ex": "Elixir", ".pl": "Perl", ".sh": "shell scripts", ".lua": "Lua"}
_NEVER = frozenset("node_modules bower_components vendor .git .hg .svn __pycache__ .venv venv site-packages .tox .mypy_cache .gradle .idea .next .nuxt .svelte-kit .turbo .yarn Pods obj .terraform".split())
_BUILT = frozenset("dist build out target coverage".split())
_SOURCE = frozenset("src app pages routes controllers lib packages addons plugins modules".split())
_TESTS = re.compile(r"(?:^|/)(?:tests?|__tests__|__mocks__|specs?|e2e|fixtures|testdata|mocks?|cypress)/|(?:[._-](?:test|spec|e2e|stories)\.\w+|(?:^|/)(?:test_\w+|conftest)\.py|(?-i:[a-z\d]Test)\.php|\.d\.[mc]?ts|\.min\.js)$", re.I)
_DECL = {
    "py": re.compile(r"^[ \t]*(?:async[ \t]+)?def[ \t]+(\w+)|^[ \t]*class[ \t]+(\w+)", re.M),
    "php": re.compile(r"\bfunction[ \t]+&?[ \t]*(\w+)[ \t]*\(|\b(?:class|trait|interface|enum)[ \t]+(\w+)", re.I),
    "js": re.compile(r"\bfunction\b[ \t*]*([\w$]+)|\bclass[ \t]+([\w$]+)|^[ \t]*(?:(?:public|private|protected|static|async|override|readonly|export|const|let|var)[ \t]+)*([\w$]+)[ \t]*(?:[:=][ \t]*(?:async\b[ \t]*)?(?:function\b|\(|[\w$]+[ \t]*=>|<)|\([^\n]*\{[ \t]*$|\([^\n{;]{0,200}\)[^\n{;(]{0,80}\{|\([ \t]*$)", re.M),
}
_HEIRS = {
    "py": re.compile(r"^[ \t]*class[ \t]+(\w+)[ \t]*\(([^)\n]{1,300})\)", re.M),
    "php": re.compile(r"\bclass[ \t]+(\w+)\s+((?:extends|implements)\s[^{]{1,400})\{", re.I),
    "js": re.compile(r"\bclass[ \t]+([\w$]+)(?:<[^{]{0,80}>)?\s+((?:extends|implements)\s[^{]{1,300})\{"),
}
_SCRIPT, _SCRIPT_END = re.compile(r"<script\b", re.I), re.compile(r"</script\s*>", re.I)
_SHORTCODE = re.compile(r"add_shortcode\(\s*[^,\n]{1,80},\s*(?:(?:array\(|\[)\s*[^,\n]{1,60},\s*)?['\"]([\w:]+)['\"]")
# Method names too common to say which class is meant.
_COMMON = frozenset("""get set run call init main start stop close open read write add remove delete update create save load find send exec execute query filter map reduce forEach push pop append join split replace format render
    handle process apply test check validate parse toString valueOf then catch next emit on off once use listen bind count all first last list show index store edit destroy copy clear reset build make data json text body status end log info
    error warn debug exists has keys values items entries trigger attr css html val each select where order insert commit rollback connect getInstance instance __construct __init__ constructor slice concat includes some every sort
    fetch post put patch head options request dispatch notify name value key id type size length contains matches encode decode""".split())


class TreeError(ValueError):
    """The path holds no source this tool reads."""


class Project:
    def __init__(self, texts: dict, notes=(), others=None):
        self.texts, self.notes, self.others = texts, list(notes), Counter(others or {})
        self.failed: dict = {}                       # file -> why it was not read
        self.odd: dict = {}                          # file -> [(line, construct)]
        self.parsed: set = set()
        self._units: OrderedDict = OrderedDict()
        self._kept = 0
        self._decl: dict = {}                        # (language, name) -> [file]
        self._py: dict = {}
        self._tails: dict = {}
        self._heirs: dict = {}                       # (language, class name) -> [(heir, file)]
        self.shortcodes: set = set()
        self.parse_seconds = 0.0
        for name in sorted(texts):
            self._index(name, texts[name])

    def lang(self, file: str) -> str:
        return LANG.get(posixpath.splitext(file)[1].lower(), "")

    def _index(self, file, text) -> None:
        lang = self.lang(file)
        seen = set()
        for m in _DECL[lang].finditer(text):
            name = m[1] or m[2] or m.lastindex and m[m.lastindex]
            if name and name not in seen and len(seen) < 4000:
                seen.add(name)
                self._decl.setdefault((lang, name.lower() if lang == "php" else name), []).append(file)
        for m in _HEIRS[lang].finditer(text):
            for base in set(re.findall(r"[\w$]+", m[2])) - {"extends", "implements"}:
                self._heirs.setdefault((lang, base), []).append((m[1], file))
        if lang == "py":
            parts = file[:-3].removesuffix("/__init__").split("/")
            for i in range(max(0, len(parts) - 7), len(parts)):
                self._py.setdefault(".".join(parts[i:]), []).append(file)
        elif lang == "js":
            self._tails.setdefault(posixpath.basename(re.sub(r"(?:/index)?\.\w+$", "", file)), []).append(file)
        elif "add_shortcode" in text:
            self.shortcodes |= {n.rpartition(":")[2] for n in _SHORTCODE.findall(text)}

    # ── parsing ──────────────────────────────────────────────────────────────

    def unit(self, file: str):
        """Parsed file, or None when it cannot be read (see ``failed``)."""
        got = self._units.get(file)
        if got is not None:
            self._units.move_to_end(file)
            return got
        text = self.texts.get(file)
        if text is None or file in self.failed:
            return None
        began = time.perf_counter()
        try:
            lang = self.lang(file)
            if lang == "js" and file.lower().endswith((".vue", ".svelte")):
                text = _scripts(text)
            got = (pyfront if lang == "py" else phpfront if lang == "php" else jsfront).parse(file, text)
        except SyntaxError as exc:
            self.failed[file] = f"syntax error in line {exc.lineno}: {clip(exc.msg, 120)}"
            return None
        except ValueError as exc:
            self.failed[file] = f"syntax: {clip(exc, 160)}"
            return None
        except (RecursionError, MemoryError):
            self.failed[file] = "nested too deeply"
            return None
        finally:
            self.parse_seconds += time.perf_counter() - began
        self.parsed.add(file)
        if got.odd:
            self.odd[file] = list(got.odd)
        self._units[file] = got
        self._kept += len(text)
        while self._kept > MAX_KEPT and len(self._units) > 1:
            old, _ = self._units.popitem(last=False)
            self._kept -= len(self.texts[old])
        return got

    # ── modules ──────────────────────────────────────────────────────────────

    def module(self, file: str, name: str) -> str:
        """The file that ``name`` means when ``file`` imports it, or ""."""
        lang = self.lang(file)
        if lang == "py":
            return self._python(file, name)
        if lang == "js":
            return self._script(file, name)
        return ""

    def _python(self, file, name) -> str:
        dots = len(name) - len(name.lstrip("."))
        name = name.lstrip(".")
        if dots:
            base = file.split("/")[:-dots]
            path = "/".join(base + (name.split(".") if name else []))
            for end in (".py", "/__init__.py"):
                if (path + end).lstrip("/") in self.texts:
                    return (path + end).lstrip("/")
            return ""
        rows = self._py.get(name.removeprefix("odoo.addons."), ())
        if not rows:
            return ""
        if "." not in name and len(rows) and not any(n.count("/") <= 1 + n.endswith("__init__.py") or posixpath.dirname(n) == posixpath.dirname(file) for n in rows):
            return ""                                 # "import redis" is not app/utils/redis.py
        return max(rows[:200], key=lambda n: (len(os.path.commonprefix([n, file])), -len(n)))

    def _script(self, file, name) -> str:
        if name.startswith("."):
            path = posixpath.normpath(posixpath.join(posixpath.dirname(file), name))
        elif name.startswith(("@/", "~/", "src/", "#/", "$lib/")):
            tail = name.partition("/")[2]
            return next((f for f in self._tails.get(posixpath.basename(re.sub(r"\.(?:js|ts|jsx|tsx)$", "", tail)), ()) if re.sub(r"(?:/index)?\.\w+$", "", f).endswith(re.sub(r"\.(?:js|ts|jsx|tsx)$", "", tail))), "")
        else:
            return ""
        stem = re.sub(r"\.(?:js|mjs|cjs|jsx)$", "", path)
        for p in (path, *(s + e for s in dict.fromkeys((path, stem)) for e in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".vue", ".svelte", "/index.ts", "/index.tsx", "/index.js", "/index.jsx"))):
            if p in self.texts:
                return p
        return ""

    def symbol(self, file: str, name: str, depth: int = 0):
        """What a top-level ``name`` of ``file`` is: Func, Class, ("static", file, Node), ("mod", file), ("lib", dotted) or None."""
        unit = self.unit(file)
        if unit is None or depth > 8:
            return None
        got = unit.top.get(name)
        if isinstance(got, (ir.Func, ir.Class)):
            return got
        if name in unit.uses and name != "*" and unit.lang != "php":
            module, what = unit.uses[name]
            return self.imported(file, module, what, depth)
        if got is not None:
            return ("static", file, got)
        if unit.lang == "php":
            return self.php_class(file, name) or self.php_func(name)
        if unit.lang == "py" and name not in ("open", "eval", "exec", "str", "int"):
            for module in unit.uses.get("*", ()):
                target = self.module(file, module)
                found = self.symbol(target, name, depth + 1) if target and target != file else None
                if found is not None:
                    return found
        return unit.classes.get(name)

    def imported(self, file, module, what, depth=0):
        target = self.module(file, module)
        if self.lang(file) == "py":
            if target:
                if not what:
                    return ("mod", target)
                found = self.symbol(target, what, depth + 1) if target != file else None
                return found or (("mod", sub) if (sub := self.module(file, module + ("" if module.endswith(".") else ".") + what)) else None)
            sub = self.module(file, module + ("" if module.endswith(".") else ".") + what) if what else ""
            return ("mod", sub) if sub else ("lib", (module + "." + what if what else module).lstrip("."))
        if target:
            return self.exported(target, what or "*", depth + 1)
        module = re.sub(r"^node:", "", module)
        module = {"fs/promises": "fs", "fs-extra": "fs", "graceful-fs": "fs", "dns/promises": "dns", "mysql2/promise": "mysql2"}.get(module, module)
        return ("lib", module if what in ("", "default") or what == "promises" else f"{module}.{what}")

    def exported(self, file: str, name: str, depth: int = 0):
        """What module ``file`` exports as ``name``; "*" is the module itself."""
        unit = self.unit(file)
        if unit is None or depth > 8:
            return None
        ex = unit.exports
        if name == "*":
            return ("mod", file) if "default" not in ex or len(ex) > 1 and not isinstance(ex["default"], (ir.Func, ir.Class)) else self._export(file, ex["default"], depth)
        if name in ex:
            return self._export(file, ex[name], depth)
        if name == "default":
            return ("mod", file) if ex else None
        for module in ex.get("*", ()):
            target = self.module(file, module)
            found = self.exported(target, name, depth + 1) if target else None
            if found is not None:
                return found
        return None

    def _export(self, file, x, depth):
        if isinstance(x, (ir.Func, ir.Class)):
            return x
        if isinstance(x, tuple):
            return self.imported(file, x[1], x[2], depth + 1)
        if isinstance(x, ir.Name):
            return self.symbol(file, x.id, depth + 1)
        return ("static", file, x)

    # ── classes and functions by name ────────────────────────────────────────

    def files_with(self, lang: str, name: str) -> list:
        return self._decl.get((lang, name.lower() if lang == "php" else name), [])

    def php_class(self, file: str, name: str):
        rows = self.files_with("php", name)
        if not rows:
            return None
        unit = self.unit(file)
        full = unit.uses.get(name, ("",))[0] if unit else ""
        want = (full or (unit.namespace + "\\" + name if unit and unit.namespace else name)).replace("\\", "/").lower()
        score = lambda f: (f == file, len(posixpath.commonprefix([posixpath.splitext(f)[0].lower()[::-1], want[::-1]])), -len(f))
        for f in sorted(rows[:60], key=score, reverse=True)[:4]:
            u = self.unit(f)
            c = next((c for n, c in u.classes.items() if n.lower() == name.lower()), None) if u else None
            if c:
                return c
        return None

    def php_func(self, name: str):
        for f in self.files_with("php", name)[:12]:
            u = self.unit(f)
            got = next((x for x in u.funcs if x.cls is None and x.name.lower() == name.lower()), None) if u else None
            if got:
                return got
        return None

    def klass(self, file: str, name: str):
        """Class that a type name written in ``file`` means."""
        name = name.strip().rpartition("\\")[2]
        if not name or self.lang(file) == "":
            return None
        if self.lang(file) == "php":
            return self.php_class(file, name)
        head, _, rest = name.partition(".")
        got = self.symbol(file, head)
        if rest and isinstance(got, tuple) and got[0] == "mod":
            got = self.symbol(got[1], rest.rpartition(".")[2])
        return got if isinstance(got, ir.Class) else None

    def bases(self, c: ir.Class, depth: int = 0) -> list:
        """The class and its parents, nearest first."""
        out = [c]
        if depth < 8:
            for b in c.bases:
                p = self.klass(c.file, b) if b else None
                if p is not None and p is not c:
                    out += [x for x in self.bases(p, depth + 1) if x not in out]
        return out

    def method(self, c: ir.Class, name: str):
        low = name.lower() if self.lang(c.file) == "php" else ""
        for k in self.bases(c):
            f = k.funcs.get(name) or (next((f for n, f in k.funcs.items() if n.lower() == low), None) if low else None)
            if f is not None and (f.body or k is c):
                return f
        return None

    def heirs(self, c: ir.Class) -> list:
        """Classes that extend ``c`` directly."""
        out = []
        for heir, file in self._heirs.get((self.lang(c.file), c.name), ())[:40]:
            k = self.klass(file, heir)
            if k is not None and k is not c and k not in out:
                out.append(k)
        return out

    def bodies(self, c: ir.Class, name: str) -> list:
        """Implementations of a method that ``c`` only declares (an interface, an abstract class)."""
        out = []
        for heir, file in self._heirs.get((self.lang(c.file), c.name), ())[:12]:
            k = self.klass(file, heir)
            f = self.method(k, name) if k is not None and k is not c else None
            if f is not None and f.body and f not in out:
                out.append(f)
        return out if len(out) <= MAX_BY_NAME else []

    def field_type(self, c: ir.Class, name: str) -> tuple:
        """``(type name, file it was written in)`` of a field."""
        for k in self.bases(c):
            if name in k.types:
                return k.types[name], k.file
        return "", ""

    def field_value(self, c: ir.Class, name: str):
        return next(((k.values[name], k.file) for k in self.bases(c) if name in k.values), (None, ""))

    def methods_named(self, lang: str, name: str) -> list:
        """Functions of classes with this name, when the name says something and few have it."""
        rows = self.files_with(lang, name)
        if name in _COMMON or len(name) < 4 or not rows or len(rows) > MAX_BY_NAME * 2:
            return []
        out = []
        for f in rows:
            u = self.unit(f)
            out += [x for x in u.funcs if x.name == name and (x.cls is not None or lang == "js")] if u else []
        return out if len(out) <= MAX_BY_NAME else []


def _scripts(text: str) -> str:
    """Only the script blocks of a Vue or Svelte file, on their own lines."""
    out, at, pos = [], 0, 0
    while begin := _SCRIPT.search(text, pos):            # one step forward each time: a tag without an end must not be read again and again
        first = text.find(">", begin.end()) + 1
        last = _SCRIPT_END.search(text, first) if first else None
        if last is None:
            break
        out += [re.sub(r"[^\n]+", "", text[at:first]), text[first:last.start()]]
        at, pos = last.start(), last.end()
    return "".join(out)


def read(path: str, everything: bool = False) -> Project:
    """Read a folder or one file as data. Dependencies, build output and (unless ``everything``) tests are left out;
    symbolic links are not followed."""
    top = Path(path).expanduser()
    if not top.exists():
        raise TreeError("path does not exist: " + clip(path, 200))
    top = top.resolve()
    texts, notes, others = {}, [], Counter()
    left = Counter()
    total = entries = 0

    def add(full: str, name: str) -> None:
        nonlocal total
        try:
            fd = os.open(full, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
            with os.fdopen(fd, "rb") as f:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    return
                data = f.read(MAX_FILE_BYTES + 1)
        except OSError:
            left["not readable"] += 1
            return
        if len(data) > MAX_FILE_BYTES:
            left[f"over {MAX_FILE_BYTES:,} bytes"] += 1
        elif len(texts) >= MAX_FILES or total + len(data) > MAX_TOTAL_BYTES:
            left["over the limit for the whole folder"] += 1
        elif _generated(data, name):
            left["minified or bundled"] += 1
        else:
            texts[name] = data.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")
            total += len(data)

    if top.is_file():
        if top.suffix.lower() not in LANG:
            raise TreeError("not a Python, PHP or JavaScript/TypeScript file: " + clip(path, 200))
        add(str(top), top.name)
    else:
        for folder, dirs, names in os.walk(top, followlinks=False):
            rel = os.path.relpath(folder, top).replace(os.sep, "/")
            rel = "" if rel == "." else rel + "/"
            inside = bool(_SOURCE & set(rel.split("/")))
            entries += len(names) + len(dirs)
            if entries > MAX_ENTRIES:
                notes.append(f"stopped after {MAX_ENTRIES:,} directory entries: the rest was not read")
                break
            keep = []
            for d in sorted(dirs):
                if d in _NEVER or d in _BUILT and not inside:
                    left[f"folder {d}/ (dependencies or build output)"] += 1
                elif os.path.islink(os.path.join(folder, d)):
                    left["symbolic link, not followed"] += 1
                elif not everything and _TESTS.search(rel + d + "/"):
                    left["test files or folders"] += 1
                else:
                    keep.append(d)
            dirs[:] = keep
            for name in sorted(names):
                full, ext = os.path.join(folder, name), os.path.splitext(name)[1].lower()
                if ext not in LANG:
                    if ext in _OTHER:
                        others[_OTHER[ext]] += 1
                elif os.path.islink(full):
                    left["symbolic link, not followed"] += 1
                elif name.endswith(".blade.php"):
                    others["Blade templates"] += 1
                elif not everything and _TESTS.search(rel + name):
                    left["test files or folders"] += 1
                else:
                    add(full, rel + name)
    if not texts:
        raise TreeError("no Python, PHP or JavaScript/TypeScript source under " + clip(path, 200))
    notes += [f"{n} left out: {what}" for what, n in left.most_common()]
    return Project(texts, notes, others)


def _generated(data: bytes, name: str) -> bool:
    """Bundles: very long lines of code. Long lines of data in a source file are fine."""
    if len(data) < 20_000 or not name.endswith((".js", ".mjs", ".cjs")):
        return False
    return len(data) / (data.count(b"\n") + 1) > 600


__all__ = ["Project", "TreeError", "read"]
