"""Next.js: files that are routes (pages/api, app/**/route), server actions and middleware.ts."""
from __future__ import annotations

import posixpath
import re

from .behaviour import Body, guard
from .js import Function, JsFile, Program
from .model import ANY, METHODS, Endpoint, Guard, Node, Result, body_guards

_PAGES = re.compile(r"^(?:(.*?)/)?(?:src/)?pages/(api(?:/.+)?)\.[mc]?[jt]sx?$")
_APP = re.compile(r"^(?:(.*?)/)?(?:src/)?app/(?:(.+)/)?route\.[mc]?[jt]sx?$")
_SEGMENT = re.compile(r"^\[(\[)?(\.\.\.)?([\w-]+)\]?\]$")


def _path(folder: str):
    """URL path of a route folder, or None for a private folder."""
    out = []
    for seg in folder.split("/") if folder else []:
        m = _SEGMENT.match(seg)
        if m:
            out.append("{" + m[3] + (":path" if m[2] else "") + ("?" if m[1] else "") + "}")
        elif seg.startswith("_"):
            return None
        elif re.match(r"^\((?:\.+\)|\.\.\.\))", seg):             # an intercepting route shows another page
            return None
        elif not (seg.startswith("(") and seg.endswith(")") or seg.startswith("@")):
            out.append(seg)
    return "/" + "/".join(out)


def _base_path(tree, root: str) -> str:
    for name, text in tree.texts.items():
        if re.fullmatch(re.escape(root + "/" if root else "") + r"next\.config\.\w+", name):
            m = re.search(r"^[ \t]*basePath[ \t]*:[ \t]*[\"'](/[^\"'\n]{1,200})[\"']", text, re.M)
            return m[1] if m else ""
    return ""


def _methods(f: JsFile) -> tuple:
    """Methods a pages/api handler compares ``req.method`` with."""
    s = f.src
    got, switch = [], False
    for i in range(s.n):
        if s.t[i] == "method" and s.t[i - 1] in (".", "?."):
            near = [i + 2, s.before(i)[1] - 2]
            got += [s.t[j].upper() for j in near if s.k[j] == "s" and s.t[i + 1 if j > i else j + 1] in ("===", "==", "!==", "!=")]
            switch = switch or s.t[i + 1] == ")" and s.t[s.m[i + 1] - 1] == "switch"
        elif switch and s.t[i] == "case" and s.k[i + 1] == "s":
            got.append(s.t[i + 1].upper())
    return tuple(dict.fromkeys(m for m in got if m in METHODS and m != "OPTIONS")) or (ANY,)


def _matcher(tree, s):
    """``path -> bool`` for ``config.matcher`` in middleware, or None when it cannot be read."""
    at = next((i for i in range(s.n) if s.t[i] == "matcher" and s.t[i + 1] == ":"), -1)
    if at < 0:
        return lambda p: True
    rows = s.args(at + 2) if s.t[at + 2] == "[" else [(at + 2, at + 3)]
    tests = []
    for a, b in rows[:100]:
        if s.t[a] == "{":
            a, b = next(((x + 2, y) for x, y in s.args(a) if s.t[x] == "source"), (a, a))
        text = tree.string(s, a, b)
        if text is None:
            return None
        deny = re.fullmatch(r"/\(\(\?!(.{1,800}?)\)\.[*+]\)", text)
        if deny:
            words = re.sub(r"\\(.)", r"\1", deny[1]).split("|")
            tests.append(lambda p, words=words: not any(p.lstrip("/").startswith(w.rstrip("$")) for w in words if w and not re.search(r"[(*+\[]", w)))
        elif re.fullmatch(r"[\w/.:*\-+]+", text):
            stem, _, rest = text.partition("/:")
            deep = bool(rest) or text.endswith("*")
            tests.append(lambda p, stem=stem.rstrip("*/"), deep=deep: p == stem or deep and p.startswith(stem + "/"))
        else:
            return None
    return lambda p: any(t(p) for t in tests)


def extract(tree, res: Result) -> list:
    nodes: dict = {}
    apps: set = set()
    prog = Program(tree, res)

    def node(root: str, src) -> Node:
        if root not in nodes:
            nodes[root] = Node("nextjs", src, 0, (root + "/" if root else "") + "app", root=True, prefix=_base_path(tree, root), style="brace")
        return nodes[root]

    for name in sorted(tree.texts):
        m = _APP.match(name) or _PAGES.match(name)
        if not m or tree.lang(name) != "js":
            continue
        text = tree.texts[name]
        is_app = bool(_APP.match(name))
        if not re.search(r"\bexport\b|\bmodule\.exports\b", text):
            continue
        root = m[1] or ""
        folder = m[2] or ""
        path = _path(folder if is_app else re.sub(r"(?:^|/)index$", "", folder))
        src = tree.src(name)
        if path is None or src is None:
            continue
        f = prog.file(name)
        group = f"{posixpath.dirname(posixpath.dirname(name)) or '.'}/"
        if is_app:
            for method in METHODS:
                row = f.exports.get(method)
                if not row:
                    continue
                at, guards, body = 0, [], None
                if row[0] != "from":
                    at = row[0]
                    guards, body = _wrapped(prog, f, method, row)
                node(root, src).ends.append(Endpoint((method,), path, method, src, at, guards, _query(f), group=group, body=body))
        elif "default" in f.exports:
            row = f.exports["default"]
            guards, body = _wrapped(prog, f, "default", row) if row[0] != "from" else ([], None)
            node(root, src).ends.append(Endpoint(_methods(f), path, "default", src, row[0] if row[0] != "from" else 0, guards, _query(f), group=group, body=body))
        apps.add(root)
    for src in tree.find("js", r"""["']use server["']"""):
        f = prog.file(src.name)
        root = next((r for r in sorted(apps, key=len, reverse=True) if src.name.startswith(r)), "")
        for name, a, b in _actions(f):
            label = f"{src.name}:actions"
            guards = prog.judge.handler(Body(src, a, b, mode="falls", ref=f))
            res.add(_action(src, name, a, guards, label))
        node(root, src)
    for root, n in nodes.items():
        for name in sorted(tree.texts):
            if re.fullmatch(re.escape(root + "/" if root else "") + r"(?:src/)?(?:middleware|proxy)\.[jt]s", name):
                _middleware(tree, res, n, name)
    return [n for n in nodes.values() if n.ends]


def _action(src, name, at, guards, label):
    from .model import Route
    return Route("nextjs", "POST", f"(server action {name})", name, src.name, src.line(at), [], guards, label, action=True)


def _middleware(tree, res, n: Node, name: str) -> None:
    src = tree.src(name)
    if src is None:
        return
    found = [g for g in body_guards(src, 0, src.n) if g.kind != "denial"]
    names = [g.name for g in found]
    clerk = any(src.t[i] in ("clerkMiddleware", "authMiddleware") for i in range(src.n))
    protects = any(src.t[i] == "protect" for i in range(src.n))
    if clerk and not protects or not (names or clerk or re.search(r"\b(?:withAuth|next-auth/middleware|auth as middleware)\b", src.text)):
        if clerk:
            res.note(f"{name}: clerkMiddleware protects nothing by itself and no protect() call was found")
        return
    test = _matcher(tree, src)
    if test is None or any(src.t[i] == "createRouteMatcher" for i in range(src.n)):
        res.note(f"{name} checks authentication for paths the tool cannot evaluate; routes are listed without that guard")
        return
    guard = Guard(f"{name}: {names[0] if names else 'auth middleware'}", "app", "auth")
    for e in n.ends:
        if isinstance(e.path, str) and test(re.sub(r"\{[^}]*\}", "x", e.path)):
            e.guards = [*e.guards, guard]
    res.note(f"{name}: routes matched by it count as guarded, because it calls {guard.name.split(': ')[1]}; read it, it may let some paths through")


def _wrapped(prog: Program, f: JsFile, name: str, row: tuple) -> tuple:
    """``(guards, body)`` of an exported handler: wrappers such as withAuth(handler) and what its body does."""
    s, out = f.src, []
    a, b = row
    if b - a == 1 and s.k[a] == "i":
        name = s.t[a]
        if name in f.functions:
            return _done(prog, f.functions[name], out)
        if name not in f.values:
            return [], None
        a, b = f.values[name]
    fn = f.function_at(a)
    if fn:
        return _done(prog, fn, out)
    for _ in range(5):
        word, j = s.dotted(a)
        if not word or s.t[j] != "(":
            break
        made = prog.value(f, a, j)
        verdict = prog.judge.judge(prog.body(made)) if isinstance(made, Function) else None
        out.append(guard(prog.res, word, "route", word, verdict, "other" if word in ("NextAuth", "betterAuth", "toNextJsHandler") else ""))
        args = s.args(j)
        inner = next((r for r in args if f.function_at(r[0])), args[0] if args else None)
        if inner is None:
            break
        fn = f.function_at(inner[0]) or (f.functions.get(s.t[inner[0]]) if inner[1] - inner[0] == 1 else None)
        if fn:
            return _done(prog, fn, out)
        a, b = inner
    return out, None


def _done(prog: Program, fn: Function, out: list) -> tuple:
    return out + prog.judge.handler(prog.body(fn, "falls")), (fn.file.src, fn.a, fn.b)


def _query(f: JsFile) -> list:
    """Query parameters read with ``searchParams.get("x")`` or ``req.query``, body fields of ``await req.json()``."""
    s = f.src
    out: dict = {}
    for i in range(s.n):
        if s.t[i] == "get" and s.t[i + 1] == "(" and s.k[i + 2] == "s" and s.t[i - 2] in ("searchParams", "params", "query"):
            out[("query", s.t[i + 2])] = 1
        elif s.t[i] in ("json", "body", "query") and s.t[i - 1] in (".", "?.") and s.t[i - 2] in ("req", "request"):
            where = "query" if s.t[i] == "query" else "body"
            first = i - 2 - (s.t[i - 3] == "await")
            if s.t[first - 1] == "=" and s.t[first - 2] == "}" and s.m[first - 2] >= 0:
                for a, _ in s.args(s.m[first - 2])[:60]:
                    if s.k[a] == "i":
                        out[(where, s.t[a])] = 1
            elif s.t[i] != "json" and s.t[i + 1] == "." and s.k[i + 2] == "i":
                out[(where, s.t[i + 2])] = 1
    return [{"name": n, "in": w, "type": "string", "required": False} for w, n in list(out)[:60]]


def _actions(f: JsFile) -> list:
    """``(name, first token, end)`` of server actions: all exports of a "use server" file, or functions with the directive."""
    s = f.src
    if s.t[0] == "use server" and s.k[0] == "s":
        out = []
        for name, row in f.exports.items():
            if row[0] == "from":
                continue
            word = s.t[row[0]] if row[1] - row[0] == 1 else name
            fn = f.functions.get(word) or f.function_at(row[0]) or (f.function_at(f.values[word][0]) if word in f.values else None)
            if fn:
                out.append((word, fn.a, fn.b))
            elif word in f.values:                    # action = authedAction(schema, async (...) => ...)
                out.append((word, *f.values[word]))
        return out
    return [(fn.name or s.t[fn.a - 1] and _name_before(s, fn.a) or "inline", fn.a, fn.b) for fn in f.by_brace.values()
            if s.k[fn.a] == "s" and s.t[fn.a] == "use server"]


def _name_before(s, a: int) -> str:
    """``const name = async (..) => {``: the name."""
    for j in range(a, max(a - 60, 0), -1):
        if s.t[j] == "=" and s.k[j - 1] == "i":
            return s.t[j - 1]
    return ""
