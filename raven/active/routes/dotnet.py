"""ASP.NET Core: attribute-routed controllers, conventional routes and minimal APIs (MapGet, MapGroup)."""
from __future__ import annotations

import re

from .model import ANY, METHODS, Endpoint, Guard, Node, Result, Route, Scopes, body_guards, join, kind_of, template, type_name

_HTTP = {f"Http{m.capitalize()}": (m,) for m in METHODS} | {"AcceptVerbs": ()}
_MAP = {f"Map{m.capitalize()}": (m,) for m in ("GET", "POST", "PUT", "PATCH", "DELETE")} | {"Map": (ANY,), "MapMethods": ()}
_MODS = frozenset("public private protected internal static async virtual override sealed abstract partial new unsafe required readonly".split())
_FROM = {"FromQuery": "query", "FromBody": "body", "FromRoute": "path", "FromHeader": "header", "FromForm": "body"}
_ROUTERS = frozenset(("WebApplication", "IEndpointRouteBuilder", "RouteGroupBuilder", "IApplicationBuilder"))
_BUILTIN = frozenset("string int long bool Guid double decimal DateTime float short".split())


class DotNet:
    def __init__(self, tree, res: Result):
        self.tree, self.res = tree, res
        self.types: dict = {}
        self.fallback: list = []                    # guards on everything
        self.patterns: list = []                    # conventional route patterns
        self.nodes: list = []
        self.extensions: dict = {}                  # name of a function that receives a router -> Node
        self.scopes: dict = {}

    # ── attributes ───────────────────────────────────────────────────────────

    def attributes(self, s, i: int) -> tuple:
        out = []
        while s.t[i] == "[" and s.m[i] > i:
            for a, b in s.args(i):
                if s.t[a + 1] == ":" and s.k[a] == "i":
                    a += 2
                name, j = s.dotted(a)
                if name:
                    out.append((name.rpartition(".")[2].removesuffix("Attribute"), j if s.t[j] == "(" else -1, a))
            i = s.m[i] + 1
        while s.t[i] in _MODS:
            i += 1
        return out, i

    def guards(self, s, attrs: list, level: str) -> list:
        out = []
        for name, paren, _ in attrs:
            text = s.raw(paren + 1, s.end(paren), 80) if paren >= 0 else ""
            if name == "Authorize":
                out.append(Guard.of(f"[Authorize{f'({text})' if text else ''}]", level, "role" if re.search(r"Roles|Policy|\"", text) else "auth"))
            elif name == "AllowAnonymous":
                out.append(Guard("[AllowAnonymous]", level, "public"))
            elif name not in _HTTP and kind_of(name) in ("auth", "role") and not name.startswith(("Api", "Produces")):
                out.append(Guard.of(f"[{name}]", level, kind_of(name)))
        return out

    def first_string(self, s, paren: int, names=("template", "Template")):
        """Value of the first positional argument; "" when there is none, None when it is not constant."""
        rows = [r for r in s.plain_args(paren) if not (s.t[r[0] + 1] == ":" and s.k[r[0]] == "i")] if paren >= 0 else []
        got = s.named_arg(paren, names, ":") or s.named_arg(paren, names) or (rows[0] if rows else None)
        return self.tree.string(s, *got) if got else ""

    # ── controllers ──────────────────────────────────────────────────────────

    def read(self, s) -> None:
        classes: dict = {}
        i = 0
        while i < s.n:
            if s.t[i] == "class" and s.k[i + 1] == "i" and s.k[i] == "i":
                self._class(s, i, [], classes)
            if s.t[i] != "[" or not (s.first[i] or s.t[i - 1] in ("{", "}", ";", "]")):
                i += 1
                continue
            attrs, j = self.attributes(s, i)
            owner = s.up[i]
            i = max(j, i + 1)
            if s.t[j] == "class":
                self._class(s, j, attrs, classes)
                i = j + 1
            elif owner in classes:
                self._method(s, j, attrs, classes[owner])
        # Conventional routing also reaches methods without an attribute.
        for brace, c in classes.items():
            i = brace + 1
            while i < s.end(brace):
                if s.t[i] == "public" and (s.first[i] or s.t[i - 1] in ("{", "}", ";")):
                    j = i
                    while s.t[j] in _MODS:
                        j += 1
                    self._method(s, j, [], c)
                i = s.m[i] + 1 if s.m[i] > i else i + 1

    def _class(self, s, j: int, attrs: list, classes: dict) -> None:
        brace, bases = j + 2, []
        while brace < j + 200 and s.t[brace] not in ("{", ";", ""):
            if s.t[brace] in (":", ",") and s.k[brace + 1] == "i":
                bases.append(s.dotted(brace + 1)[0].rpartition(".")[2])
            brace = s.m[brace] + 1 if s.m[brace] > brace else s.skip_generic(brace) if s.t[brace] == "<" and s.skip_generic(brace) > brace else brace + 1
        if s.t[brace] == "{" and brace not in classes:
            row = {"src": s, "name": s.t[j + 1], "attrs": attrs, "bases": bases, "methods": [], "at": j, "brace": brace}
            classes[brace] = row
            known = self.types.get(row["name"])
            if known and known["attrs"] is not attrs:          # a partial class
                known["attrs"] += attrs
                classes[brace] = known if known["src"] is s else row
            self.types.setdefault(row["name"], row)

    def _method(self, s, j: int, attrs: list, owner: dict) -> None:
        stop = j + 60
        while j < stop and s.t[j] not in ("(", ";", "{", "}", "=", ""):
            j = s.skip_generic(j) if s.t[j] == "<" and s.skip_generic(j) > j else j + 1
        if s.t[j] != "(" or s.k[j - 1] != "i" or s.t[j - 1] == owner["name"] or any(m[2] == j for m in owner["methods"]):
            return
        body = s.end(j) + 1
        rng = (body + 1, s.end(body)) if s.t[body] == "{" else None
        if s.t[body] == "=>":
            end = body + 1
            while end < s.n and s.t[end] != ";":
                end = s.m[end] + 1 if s.m[end] > end else end + 1
            rng = (body + 1, end)
        owner["methods"].append((s.t[j - 1], attrs, j, rng))

    def controllers(self) -> None:
        for c in sorted(self.types.values(), key=lambda r: (r["src"].name, r["at"])):
            chain, todo = [], [c]
            while todo and len(chain) < 20:
                x = todo.pop(0)
                if x not in chain:
                    chain.append(x)
                    todo += [self.types[b] for b in x["bases"] if b in self.types]
            names = {a[0] for x in chain for a in x["attrs"]}
            bases = {b for x in chain for b in x["bases"]}
            s = c["src"]
            if "abstract" in s.t[max(0, c["at"] - 4):c["at"]] or "NonController" in names:
                continue
            if not (bases & {"Controller", "ControllerBase", "ODataController"} or "ApiController" in names or c["name"].endswith("Controller")):
                continue
            guards = [g for x in chain for g in self.guards(x["src"], x["attrs"], "class")]
            tops = next((r for x in chain for r in [[self.first_string(x["src"], a[1]) for a in x["attrs"] if a[0] == "Route"]] if r), [])
            area = next((self.first_string(x["src"], a[1]) or "" for x in chain for a in x["attrs"] if a[0] == "Area"), "")
            done: set = set()
            for x in chain:
                for m in x["methods"]:
                    if (m[0], len(x["src"].args(m[2]))) not in done:
                        done.add((m[0], len(x["src"].args(m[2]))))
                        self.action(c, x["src"], m, tops, area, guards)

    def action(self, c: dict, s, m: tuple, tops: list, area: str, guards: list) -> None:
        name, attrs, paren, body = m
        if any(a[0] == "NonAction" for a in attrs):
            return
        ctrl = c["name"].removesuffix("Controller")
        verbs: list = []
        paths: list = []
        for deco, at, tok in attrs:
            if deco in _HTTP:
                verbs += _HTTP[deco] or [s.t[x].upper() for x in range(at, s.end(at)) if s.k[x] == "s" and s.t[x].upper() in METHODS]
                own = self.first_string(s, at) if deco != "AcceptVerbs" else ""
                if own != "":
                    paths.append((own, tok, _HTTP[deco]))
            elif deco == "Route":
                paths.append((self.first_string(s, at), tok, ()))
        at = attrs[0][2] if attrs else paren - 1
        if not tops and not paths:
            if not self.patterns or not ({"Controller"} & set(c["bases"])) or not name[:1].isupper():
                return
            for pattern in self.patterns:
                path = re.sub(r"\{controller(?:=\w+)?\}", ctrl, re.sub(r"\{action(?:=\w+)?\}", name, re.sub(r"\{area(?::\w+)?\}", area, pattern)))
                path = re.sub(r"/?\{id\?\}", "", path) if "id" not in s.t[paren:s.end(paren)] else path
                self.emit(c, s, name, tuple(dict.fromkeys(verbs)) or ("GET",), path, at, paren, body, attrs, guards)
                break
            return
        for path, tok, own in paths or [("", at, ())]:
            for top in tops or [""]:
                if top is None or path is None:
                    self.res.skip("aspnet", s, tok, s.raw(tok, tok + 4), "the path is computed at run time")
                    continue
                full = path.removeprefix("~") if path.startswith(("/", "~/")) else join("/" + top.strip("/") if top.strip("/") else "", path) if path else "/" + top.strip("/")
                full = re.sub(r"\[controller\]", ctrl, full, flags=re.I)
                full = re.sub(r"\[action\]", name.removesuffix("Async"), full, flags=re.I)
                full = re.sub(r"\[area\]", area, full, flags=re.I)
                self.emit(c, s, name, own or tuple(dict.fromkeys(verbs)) or (ANY,), full, tok, paren, body, attrs, guards)

    def emit(self, c, s, name, verbs, path, at, paren, body, attrs, guards) -> None:
        full, params = template(path if path.startswith("/") else "/" + path, "brace")
        mine = guards + self.guards(s, attrs, "route")
        if not any(g.protects or g.kind == "public" for g in mine):
            mine = mine + self.fallback
        reads = self.params(s, paren, {p["name"].lower() for p in params})
        types = {p["name"].lower(): p["type"] for p in reads if p["in"] == "path"}
        for p in params:
            p["type"] = types.get(p["name"].lower(), p["type"]) if p["type"] == "string" else p["type"]
        mine = mine + (body_guards(s, *body) if body else [])
        for verb in verbs:
            self.res.add(Route("aspnet", verb, full, f"{c['name']}.{name}", s.name, s.line(at), [dict(p) for p in params] + [p for p in reads if p["in"] != "path"],
                               list(mine), f"{c['src'].name}:{c['name']}"))

    def params(self, s, paren: int, in_path: set) -> list:
        out = []
        for a, b in s.args(paren)[:40]:
            attrs, j = self.attributes(s, a) if s.t[a] == "[" else ([], a)
            end = next((x for x in range(j, b) if s.t[x] == "="), b)
            name, typ = s.t[end - 1], s.t[j]
            where = next((_FROM[x[0]] for x in attrs if x[0] in _FROM), "")
            if any(x[0] == "FromServices" for x in attrs) or end - j < 2:
                continue
            if name.lower() in in_path:
                out.append({"name": name, "in": "path", "type": type_name(typ), "required": True})
            elif typ in _BUILTIN:
                out.append({"name": name, "in": where or "query", "type": type_name(typ) or "string", "required": False})
            elif where == "body" or not where and typ in self.types:
                out += self.fields(typ)
        return [p if p["type"] else {**p, "type": "string"} for p in out]

    def fields(self, name: str) -> list:
        row = self.types.get(name)
        if not row:
            return []
        s, out = row["src"], []
        for i in range(row["brace"] + 1, s.end(row["brace"])):
            if s.t[i] == "{" and s.t[i + 1] in ("get", "init", "set") and s.k[i - 1] == "i" and len(out) < 60:
                typ = s.t[i - 2] if s.t[i - 2] != "?" else s.t[i - 3]
                out.append({"name": s.t[i - 1][:1].lower() + s.t[i - 1][1:], "in": "body", "type": type_name(typ) or "string", "required": False})
        return out

    # ── minimal APIs ─────────────────────────────────────────────────────────

    def node(self, s, label: str, at: int, root: bool, prefix="") -> Node:
        node = Node("aspnet", s, at, label, root=root, prefix=prefix, style="brace")
        self.nodes.append(node)
        return node

    def program(self, s) -> None:
        """Routers a file declares: the built application and functions that receive a router."""
        scope = self.scopes[s.name] = Scopes()
        for i in range(s.n):
            x = s.t[i]
            if x == "Build" and s.t[i - 1] == "." and s.t[i + 1] == "(" and "WebApplication" in s.text:
                j = i
                while j > i - 30 and s.t[j] != "=" and not s.first[j]:
                    j -= 1
                if s.t[j] != "=":
                    j = next((y for y in range(j, j + 6) if s.t[y] == "="), -1)
                if j > 0 and s.k[j - 1] == "i":
                    scope.bind(s.t[j - 1], 0, s.n, self.node(s, s.t[j - 1], i, True))
            elif x in _ROUTERS and s.up[i] >= 0 and s.t[s.up[i]] == "(" and s.k[i + 1] == "i" and s.k[s.up[i] - 1] == "i":
                paren = s.up[i]
                body = s.end(paren) + 1
                if s.t[body] in ("{", "=>"):
                    node = self.node(s, s.t[paren - 1], i, False)
                    scope.bind(s.t[i + 1], body, s.end(body) if s.t[body] == "{" else body + 400, node)
                    self.extensions.setdefault(s.t[paren - 1], node)

    def minimal(self, s) -> None:
        scope = self.scopes[s.name]
        chain: dict = {}
        for i in range(1, s.n):
            x = s.t[i]
            if s.k[i] != "i" or s.t[i - 1] != ".":
                continue
            paren = s.skip_generic(i + 1)
            if s.t[paren] != "(":
                continue
            j = i - 2
            if s.t[j] == ")":
                got = chain.get(j)
            else:
                name, first = s.before(j)
                got = scope.bound(name, i) if "." not in name else None
            if got is None:
                continue
            close = s.end(paren)
            chain[close] = got
            args = s.args(paren)
            if isinstance(got, list):                # endpoints just declared: .RequireAuthorization()
                extra = self.convention(s, x, paren)
                for e in got:
                    e.guards = e.guards + extra
            elif x == "MapGroup" and args:
                child = self.node(s, self._assigned(s, i) or "group", i, False, self.tree.string(s, *args[0]))
                got.mount(i, child)
                chain[close] = child
                name = self._assigned(s, i)
                if name:
                    brace = s.block_of(i)
                    scope.bind(name, *((brace, s.end(brace)) if brace >= 0 else (0, s.n)), child)
            elif x in _MAP and args and len(args) >= 2:
                methods = _MAP[x] or tuple(s.t[y].upper() for y in range(*args[1]) if s.k[y] == "s" and s.t[y].upper() in METHODS) or (ANY,)
                a, b = args[-1]
                guards, params, shown = [], [], s.raw(a, b, 60)
                attrs, a = self.attributes(s, a) if s.t[a] == "[" else ([], a)
                guards += self.guards(s, attrs, "route")
                arrow = next((y for y in range(a, min(b, a + 400)) if s.t[y] == "=>"), -1)
                path = self.tree.string(s, *args[0])
                if arrow > 0:
                    shown = "inline"
                    guards += body_guards(s, arrow, b)
                    if s.t[a] == "(":
                        params = self.params(s, a, {p["name"].lower() for p in template(path or "", "brace")[1]})
                end = Endpoint(methods, path, shown, s, i, guards, params, s.raw(*args[0]))
                got.ends.append(end)
                chain[close] = [end]
            elif x in ("MapControllers", "MapControllerRoute", "MapDefaultControllerRoute", "MapAreaControllerRoute"):
                j = close + 1
                while s.t[j] == "." and s.t[j + 2] == "(":
                    self.fallback += [Guard(g.name, "app", g.kind) for g in self.convention(s, s.t[j + 1], j + 2) if g.kind != "public"]
                    j = s.end(j + 2) + 1
            elif x in self.extensions and self.extensions[x].src is not None and x not in _MAP:
                got.mount(i, self.extensions[x])
            elif not isinstance(got, list):
                extra = self.convention(s, x, paren)
                got.use(0, [Guard(g.name, "router", g.kind) for g in extra], "all")

    def convention(self, s, name: str, paren: int) -> list:
        if name == "RequireAuthorization":
            text = s.raw(paren + 1, s.end(paren), 60)
            return [Guard.of(f"RequireAuthorization({text})", "route", "role" if text else "auth")]
        if name == "AllowAnonymous":
            return [Guard("AllowAnonymous()", "route", "public")]
        if name == "AddEndpointFilter":
            text = s.raw(paren - 4, paren, 60)
            return [Guard.of(text, "route", kind_of(text))]
        return []

    def _assigned(self, s, i: int) -> str:
        j = i
        while j > i - 60 and j > 0 and not (s.first[j] and s.t[j] != ".") and s.t[j] != "=":
            j = s.m[j] - 1 if 0 <= s.m[j] < j else j - 1
        j = j if s.t[j] == "=" else next((y for y in range(j, min(j + 6, i)) if s.t[y] == "="), -1)
        return s.t[j - 1] if j > 0 and s.k[j - 1] == "i" else ""

    def run(self) -> list:
        for s in self.tree.find("cs", r"\b(?:FallbackPolicy|AuthorizeFilter|MapControllerRoute|MapDefaultControllerRoute)\b"):
            for i in range(s.n):
                if s.t[i] == "FallbackPolicy" and s.t[i + 1] == "=" and s.t[i + 2] != "null" or s.t[i] == "AuthorizeFilter" and s.t[i + 1] == "(" and s.t[i - 1] == "new":
                    self.fallback.append(Guard(s.t[i], "app", "auth"))
                elif s.t[i] == "MapControllerRoute" and s.t[i + 1] == "(":
                    got = s.named_arg(i + 1, ("pattern",), ":") or (s.args(i + 1)[1] if len(s.args(i + 1)) > 1 else None)
                    text = self.tree.string(s, *got) if got else None
                    self.patterns += [text] if text else []
                elif s.t[i] == "MapDefaultControllerRoute":
                    self.patterns.append("{controller=Home}/{action=Index}/{id?}")
        for s in self.tree.find("cs", r"\b(?:class|record)\b"):
            self.read(s)
        files = list(self.tree.find("cs", r"\bMap(?:Get|Post|Put|Patch|Delete|Group|Methods|Controllers|ControllerRoute)\b|\bWebApplication\b|\bRouteGroupBuilder\b|\bIEndpointRouteBuilder\b"))
        for s in files:
            self.program(s)
        for s in files:
            self.minimal(s)
        self.controllers()
        return [n for n in self.nodes if n.ends or n.mounts]


def extract(tree, res: Result) -> list:
    return DotNet(tree, res).run()
