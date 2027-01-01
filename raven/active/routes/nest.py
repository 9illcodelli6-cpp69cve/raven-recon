"""NestJS controllers: decorators of the class and the method, global prefix and global guards."""
from __future__ import annotations

from .model import ANY, METHODS, Endpoint, Guard, Node, Result, body_guards, kind_of, type_name

_VERBS = {m.capitalize(): (m,) for m in METHODS} | {"All": (ANY,), "Sse": ("GET",)}
_IN = {"Param": "path", "Query": "query", "Body": "body", "Headers": "header"}
_SKIP = frozenset("export default abstract public private protected async static override readonly".split())
# Decorators that describe or transform, whatever their name sounds like.
_QUIET = ("Api", "Http", "Use", "Header", "Render", "Redirect", "Version", "Is", "Cache")


def guards_of(src, decos: list, level: str) -> list:
    out = []
    for name, paren, _ in decos:
        if name == "UseGuards" and paren >= 0:
            out += [Guard.of(src.raw(a, b), level, kind_of(src.raw(a, b).split("(")[0].removeprefix("new "))) for a, b in src.args(paren)]
        elif not name.startswith(_QUIET) and name not in _VERBS:
            kind = kind_of(name)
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


def extract(tree, res: Result) -> list:
    root = None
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
                root.use(0, [Guard.of(s.raw(a + (s.t[a] == "new"), b), "app") for a, b in s.args(i + 1)], "all")
            elif s.t[i] == "APP_GUARD" and s.up[i] >= 0 and s.t[s.up[i]] == "{":
                for a, b in s.args(s.up[i]):
                    if s.t[a] in ("useClass", "useExisting", "useFactory") and s.t[a + 1] == ":":
                        root.use(0, [Guard.of(s.raw(a + 2, b), "app")], "all")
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
            _controller(tree, res, s, ctrl, decos, s.t[j + 1], brace, root, nodes, cache, versioned)
            i = brace + 1 if s.t[brace] != "{" else s.end(brace)
    return ([root] if root and nodes else []) + nodes


def _object(s, rng, name):
    return next(((a + 2, b) for a, b in s.args(rng[0]) if s.t[a] == name and s.t[a + 1] == ":"), None)


def _paths(tree, s, rng) -> list:
    return [tree.string(s, *r) for r in s.args(rng[0])] if s.t[rng[0]] == "[" else [tree.string(s, *rng)]


def _controller(tree, res, s, ctrl, decos, name, brace, root, nodes, cache, versioned) -> None:
    args = s.args(ctrl[1]) if ctrl[1] >= 0 else []
    prefixes, version = [""], ""
    if args and s.t[args[0][0]] == "{":
        got, ver = _object(s, args[0], "path"), _object(s, args[0], "version")
        prefixes = _paths(tree, s, got) if got else [""]
        version = tree.string(s, *ver) if ver else ""
    elif args:
        prefixes = _paths(tree, s, args[0])
    own = guards_of(s, decos, "class")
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
        inner = body_guards(s, body + 1, s.end(body)) if s.t[body] == "{" else []
        for deco, paren, at in decos:
            if deco not in _VERBS:
                continue
            rows = s.args(paren) if paren >= 0 else []
            for path in _paths(tree, s, rows[0]) if rows else [""]:
                for node in made:
                    node.ends.append(Endpoint(_VERBS[deco], path, f"{name}.{s.t[j]}", s, at, own + guards_of(s, decos, "route") + inner,
                                              _params(tree, s, j + 1, cache), s.raw(*rows[0]) if rows else "", f"{s.name}:{name}"))
        i = s.end(body) + 1 if s.t[body] == "{" else i
