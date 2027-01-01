"""NestJS controllers: decorators of the class and the method, global prefix and global guards."""
from __future__ import annotations

from .behaviour import Body, guard
from .js import Function, Program
from .model import ANY, METHODS, Endpoint, Guard, Node, Result, kind_of, type_name

_VERBS = {m.capitalize(): (m,) for m in METHODS} | {"All": (ANY,), "Sse": ("GET",)}
_IN = {"Param": "path", "Query": "query", "Body": "body", "Headers": "header"}
_SKIP = frozenset("export default abstract public private protected async static override readonly".split())
# Decorators that describe or transform, whatever their name sounds like.
_QUIET = ("Api", "Http", "Use", "Header", "Render", "Redirect", "Version", "Is", "Cache")


def guard_class(prog: Program, src, a: int, b: int, level: str, depth: int = 0) -> Guard:
    """A guard given to ``UseGuards``: what its ``canActivate`` returns decides, then its name."""
    f = prog.file(src.name)
    a += src.t[a] == "new"
    name, j = src.dotted(a)
    shown = src.raw(a, b)
    got = prog.value(f, a, j) if name else None
    if isinstance(got, tuple) and got[0] == "class" and got[1]:
        file, cls = got[1], got[2]
        fn = file.functions.get(f"{cls}.canActivate")
        if fn:
            return guard(prog.res, shown, level, name, prog.judge.judge(prog.body(fn, "bool")))
        s = file.src
        brace = next((x for x, n in file.classes.items() if n == cls), -1)
        up = next((x + 1 for x in range(max(brace - 30, 0), brace) if s.t[x] == "extends"), -1)
        if up > 0 and depth < 6:                     # class JwtAuthGuard extends AuthGuard("jwt") {}
            base = guard_class(prog, s, up, brace, level, depth + 1)
            return Guard(shown, level, base.kind, base.by, f"extends {base.name}", base.at)
    return guard(prog.res, shown, level, name, None)


def decorator(prog: Program, src, at: int, name: str, level: str, depth: int = 0):
    """Guards behind a decorator of the project, or None when its code is not in the tree: ``Auth = () =>
    applyDecorators(UseGuards(X))``. One that only stores metadata guards nothing by itself."""
    fn = prog.value(prog.file(src.name), at, src.dotted(at)[1])
    if not isinstance(fn, Function) or depth > 3:
        return None
    s, out, known = fn.file.src, [], False
    for i in range(fn.a, min(fn.b, fn.a + 1000)):
        if s.t[i] == "UseGuards" and s.t[i + 1] == "(":
            out += [guard_class(prog, s, a, b, level) for a, b in s.args(i + 1)]
            known = True
        elif s.t[i] == "SetMetadata":
            known = True
    if known and not out and kind_of(name) in ("auth", "role"):
        out.append(Guard("@" + name, level, "other", "metadata", "it only stores metadata; a guard has to read it", f"{s.name}:{s.line(fn.a)}"))
    elif known and not out:
        return None
    return out if known else None


def guards_of(prog: Program, src, decos: list, level: str) -> list:
    out = []
    for name, paren, at in decos:
        if name == "UseGuards" and paren >= 0:
            out += [guard_class(prog, src, a, b, level) for a, b in src.args(paren)]
        elif not name.startswith(_QUIET) and name not in _VERBS:
            kind = kind_of(name)
            inside = decorator(prog, src, at + 1, name, level) if paren >= 0 else None
            if inside is not None:
                shown = f"@{name}({', '.join(src.raw(a, b, 40) for a, b in src.args(paren)[:4])})"
                out += [Guard(shown if g.by == "metadata" else f"@{name}: {g.name}", g.level, g.kind, g.by, g.why, g.at) for g in inside]
                continue
            if kind != "other":
                shown = f"@{name}({', '.join(src.raw(a, b, 40) for a, b in src.args(paren)[:4])})" if paren >= 0 else "@" + name
                out.append(Guard.of(shown, level, kind))
    return out


def dto_fields(tree, name: str, cache: dict) -> list:
    """Property names of a TypeScript class or interface."""
    if not cache:
        cache[""] = []
        for s in tree.find("js", r"\b(?:class|interface)\s+\w+(?:Dto|DTO|Input|Request|Body|Payload|Params|Query)\b"):
            for i in range(s.n):
                if s.t[i] in ("class", "interface") and s.k[i + 1] == "i":
                    j = i + 2
                    while j < i + 40 and s.t[j] not in ("{", ""):
                        j += 1
                    if s.t[j] != "{":
                        continue
                    rows, x, end = [], j + 1, s.end(j)
                    while x < end and len(rows) < 60:
                        if s.t[x] == "@":
                            x = max(s.decorators(x)[1], x + 1)
                            continue
                        if s.k[x] == "i" and s.t[x + 1 + (s.t[x + 1] in ("?", "!"))] == ":":
                            opt = s.t[x + 1] == "?"
                            colon = x + 1 + (s.t[x + 1] in ("?", "!"))
                            rows.append((s.t[x], {"number": "integer", "boolean": "boolean"}.get(s.t[colon + 1], "string"), not opt))
                            x = colon + 1
                            while x < end and t_end(s, x):
                                x = s.m[x] + 1 if s.m[x] > x else x + 1
                            continue
                        x = s.m[x] + 1 if s.m[x] > x else x + 1
                    cache.setdefault(s.t[i + 1], rows)
    return cache.get(name, [])


def t_end(s, x: int) -> bool:
    return not (s.t[x] == ";" or s.first[x])


def _params(tree, s, paren: int, cache: dict) -> list:
    out = []
    for a, b in s.args(paren)[:40]:
        decos, j = s.decorators(a)
        for name, at, _ in decos:
            where = _IN.get(name)
            if not where:
                continue
            args = s.args(at) if at >= 0 else []
            while s.t[j] in _SKIP:
                j += 1
            typ = s.t[j + 2] if s.t[j + 1] == ":" else ""
            pipe = next((type_name(s.t[x]) for x, y in args[1:] for x in range(x, y) if type_name(s.t[x])), "")
            if args and s.k[args[0][0]] == "s":
                out.append({"name": s.t[args[0][0]], "in": where, "type": pipe or {"number": "integer"}.get(typ, "string"), "required": where == "path"})
            else:
                out += [{"name": n, "in": where, "type": ty, "required": need} for n, ty, need in dto_fields(tree, typ, cache)]
    return out


def _model(s, paren: int) -> str:
    """Type of the ``@Body()`` parameter."""
    for a, b in s.args(paren)[:40]:
        decos, j = s.decorators(a)
        if any(d[0] == "Body" for d in decos):
            colon = next((x for x in range(j, b) if s.t[x] == ":"), -1)
            return s.t[colon + 1] if colon > 0 else ""
    return ""


def extract(tree, res: Result) -> list:
    root = None
    prog = Program(tree, res)
    cache: dict = {}
    nodes: list = []
    for s in tree.find("js", r"\b(?:APP_GUARD|useGlobalGuards|setGlobalPrefix|enableVersioning)\b"):
        root = root or Node("nestjs", s, 0, "app", root=True, style="colon")
        for i in range(s.n):
            if s.t[i] == "setGlobalPrefix" and s.t[i + 1] == "(" and s.args(i + 1):
                root.prefix = tree.string(s, *s.args(i + 1)[0])
                if len(s.args(i + 1)) > 1:
                    res.note("nestjs: setGlobalPrefix excludes some routes; those are listed with the prefix")
            elif s.t[i] == "useGlobalGuards" and s.t[i + 1] == "(":
                root.use(0, [guard_class(prog, s, a, b, "app") for a, b in s.args(i + 1)], "all")
            elif s.t[i] == "APP_GUARD" and s.up[i] >= 0 and s.t[s.up[i]] == "{":
                for a, b in s.args(s.up[i]):
                    if s.t[a] in ("useClass", "useExisting", "useFactory") and s.t[a + 1] == ":":
                        root.use(0, [guard_class(prog, s, a + 2, b, "app")], "all")
            elif s.t[i] == "enableVersioning":
                res.note("nestjs: versioning is on; a version set on a controller is added as /v<version>, which is right for URI versioning only")
    versioned = any("versioning is on" in n for n in res.notes)
    for s in tree.find("js", r"@Controller\b"):
        i = 0
        while i < s.n:
            if s.t[i] != "@":
                i += 1
                continue
            decos, j = s.decorators(i)
            if j == i:
                i += 1
                continue
            ctrl = next((d for d in decos if d[0] == "Controller"), None)
            while s.t[j] in _SKIP:
                j += 1
            if not ctrl or s.t[j] != "class":
                i = j
                continue
            brace = j + 1
            while brace < j + 80 and s.t[brace] not in ("{", ""):
                brace += 1
            _controller(tree, prog, s, ctrl, decos, s.t[j + 1], brace, root, nodes, cache, versioned)
            i = brace + 1 if s.t[brace] != "{" else s.end(brace)
    return ([root] if root and nodes else []) + nodes


def _object(s, rng, name):
    return next(((a + 2, b) for a, b in s.args(rng[0]) if s.t[a] == name and s.t[a + 1] == ":"), None)


def _paths(tree, s, rng) -> list:
    return [tree.string(s, *r) for r in s.args(rng[0])] if s.t[rng[0]] == "[" else [tree.string(s, *rng)]


def _controller(tree, prog, s, ctrl, decos, name, brace, root, nodes, cache, versioned) -> None:
    args = s.args(ctrl[1]) if ctrl[1] >= 0 else []
    prefixes, version = [""], ""
    if args and s.t[args[0][0]] == "{":
        got, ver = _object(s, args[0], "path"), _object(s, args[0], "version")
        prefixes = _paths(tree, s, got) if got else [""]
        version = tree.string(s, *ver) if ver else ""
    elif args:
        prefixes = _paths(tree, s, args[0])
    own = guards_of(prog, s, decos, "class")
    roots = [g for _, _, _, gs in root.uses for g in gs] if root else []
    made = []
    for prefix in prefixes[:20]:
        if version and versioned:
            prefix = None if prefix is None else f"v{version}/{prefix}"
        made.append(Node("nestjs", s, ctrl[2], name, root=root is None, prefix=prefix, style="colon"))
        nodes.append(made[-1])
        if root:
            root.mount(1, made[-1])
    i, end = brace + 1, s.end(brace)
    while i < end:
        if s.t[i] != "@":
            i = s.m[i] + 1 if s.m[i] > i else i + 1
            continue
        decos, j = s.decorators(i)
        i = max(j, i + 1)
        while s.t[j] in _SKIP or s.t[j] == "*":
            j += 1
        if s.t[j + 1] != "(" or s.k[j] != "i":
            continue
        body = s.end(j + 1) + 1
        while body < end and s.t[body] not in ("{", ";", "@"):
            body = s.skip_generic(body) if s.t[body] == "<" and s.skip_generic(body) > body else body + 1
        inner = prog.judge.handler(Body(s, body + 1, s.end(body), mode="falls", ref=prog.file(s.name))) if s.t[body] == "{" else []
        route = guards_of(prog, s, decos, "route")
        mine = own + route
        if any(g.protects for g in roots + mine):    # a guard is there that can read @Roles(...)
            mine = [Guard(g.name, g.level, "role", "name", "metadata, read by a guard") if g.by == "metadata" else g for g in mine]
        for deco, paren, at in decos:
            if deco not in _VERBS:
                continue
            rows = s.args(paren) if paren >= 0 else []
            for path in _paths(tree, s, rows[0]) if rows else [""]:
                for node in made:
                    node.ends.append(Endpoint(_VERBS[deco], path, f"{name}.{s.t[j]}", s, at, mine + inner,
                                              _params(tree, s, j + 1, cache), s.raw(*rows[0]) if rows else "", f"{s.name}:{name}",
                                              body=(s, body + 1, s.end(body)) if s.t[body] == "{" else None, model=_model(s, j + 1)))
        i = s.end(body) + 1 if s.t[body] == "{" else i
