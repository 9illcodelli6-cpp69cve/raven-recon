"""JAX-RS resources (Jersey, RESTEasy, Quarkus), servlets with their filters, and ``web.xml``."""
from __future__ import annotations

import re

from .behaviour import Body, guard
from .jvm import Spring, ant, granted
from .model import ANY, METHODS, Guard, Result, Route, join, template, type_name

_VERBS = {m: (m,) for m in METHODS}
_IN = {"PathParam": "path", "QueryParam": "query", "HeaderParam": "header", "CookieParam": "cookie", "FormParam": "body", "RestPath": "path", "RestQuery": "query", "RestForm": "body", "MatrixParam": "path"}
_DO = {"doGet": ("GET",), "doPost": ("POST",), "doPut": ("PUT",), "doDelete": ("DELETE",), "doPatch": ("PATCH",), "service": (ANY,)}
_NO_BODY = frozenset("Context Suspended BeanParam PathParam QueryParam HeaderParam CookieParam FormParam MatrixParam RestPath RestQuery RestForm Auth".split())


def _last(name: str) -> str:
    return name.rpartition(".")[2]


class JaxRs(Spring):
    """Reads classes the way the Spring reader does, with other annotations."""

    def marked(self, annos: list) -> bool:
        return any(_last(a[0]) in _VERBS or _last(a[0]) == "Path" for a in annos)

    def run(self) -> None:
        for s in self.tree.find("java", r"@(?:\w+\.)*Path\b"):
            if re.search(r"\b(?:javax|jakarta)\.ws\.rs\b", s.text):
                self.read(s)
        base = self.application()
        for row in sorted(self.types.values(), key=lambda r: (r.s.name, r.at)):
            own = self._path(row)
            if own is None and not any(self._path(self.types[p]) is not None for p in row.parents if p in self.types) or row.s.t[row.at] == "interface" and self._implemented(row):
                continue
            chain, todo = [], [row]
            while todo and len(chain) < 20:
                c = todo.pop(0)
                if c not in chain:
                    chain.append(c)
                    todo += [self.types[p] for p in c.parents if p in self.types]
            prefixes = next((v for c in chain for v in [self._path(c)] if v is not None), [""])
            guards = next((g for c in chain for g in [self.guards(c.s, c.annos, "class")] if g), [])
            done: set = set()
            for c in chain:
                for name, annos, paren, body in c.methods:
                    if (name, len(c.s.args(paren))) not in done:
                        done.add((name, len(c.s.args(paren))))
                        self.resource(row, c, name, annos, paren, body or self._body(row, name), [base + "/" + (p or "").strip("/") if p is not None else None for p in prefixes], guards)

    def _implemented(self, row) -> bool:
        return any(row.name in t.parents for t in self.types.values())

    def _body(self, row, name: str):
        got = self.method_body(row.s, row.brace, name)
        return (got.a, got.b) if got else None

    def application(self) -> str:
        for s in self.tree.find("java", r"@(?:\w+\.)*ApplicationPath\b"):
            for i in range(s.n):
                if s.t[i] == "ApplicationPath" and s.t[i + 1] == "(" and s.t[i - 1] in ("@", "."):
                    got = self.values(s, i + 1, ("value",))
                    if got and got[0]:
                        self.res.note(f"jax-rs: application path /{got[0].strip('/')} from {s.name}")
                        return "/" + got[0].strip("/") if got[0].strip("/") else ""
        for name, text in self.tree.config(r"application[\w.-]*\.(?:properties|ya?ml)$"):
            m = re.search(r"^[ \t]*(?:quarkus\.(?:rest|resteasy|resteasy-reactive)\.path)[ \t]*[=:][ \t]*[\"']?(/[\w/.-]{1,100})", text, re.M)
            if m:
                return m[1].rstrip("/")
        return ""

    def _path(self, c):
        for name, paren, _ in c.annos:
            if _last(name) == "Path":
                return self.values(c.s, paren, ("value",)) or [""]
        return None

    def guards(self, s, annos: list, level: str) -> list:
        """Role annotations, and name bindings such as ``@Secured`` whose filter is in the tree."""
        out = granted(s, [a for a in annos if _last(a[0]) not in ("Path", "Produces", "Consumes", "Authenticated")], level)
        out += [Guard("@Authenticated", level, "auth", "body") for a in annos if _last(a[0]) == "Authenticated"]
        for name, _, _ in annos:
            verdict = self.bound().get(_last(name))
            if verdict:
                out = [g for g in out if not g.name.startswith("@" + _last(name))] + [guard(self.res, "@" + _last(name), level, _last(name), verdict)]
        return out

    def bound(self) -> dict:
        """Verdicts of the ContainerRequestFilters, by the annotation that binds them."""
        if "jaxrs filters" not in self.tree.cache:
            out = self.tree.cache["jaxrs filters"] = {}
            for s in self.tree.find("java", r"\bContainerRequestFilter\b"):
                for i in range(s.n):
                    if s.t[i] != "class" or s.k[i + 1] != "i" or "ContainerRequestFilter" not in s.t[i:i + 40]:
                        continue
                    brace = next((x for x in range(i, min(i + 60, s.n)) if s.t[x] == "{"), -1)
                    body = self.method_body(s, brace, "filter", "hook") if brace > 0 else None
                    verdict = self.judge.judge(body) if body else None
                    names = [s.t[x + 1] for x in range(max(i - 40, 0), i) if s.t[x] == "@" and s.t[x + 1] not in ("Provider", "Priority", "PreMatching", "ApplicationScoped", "Component")]
                    for n in names or [""]:
                        out.setdefault(n, verdict)
        return self.tree.cache["jaxrs filters"]

    def resource(self, row, c, name, annos, paren, body, prefixes, guards) -> None:
        s = c.s
        verbs = tuple(dict.fromkeys(m for a in annos for m in _VERBS.get(_last(a[0]), ())))
        path = next((v for a in annos if _last(a[0]) == "Path" for v in self.values(s, a[1], ("value",))), "")
        at = annos[0][2]
        if not verbs:
            self.res.skip("jax-rs", s, at, f"@Path({path!r}) {row.name}.{name}", "a sub-resource locator: the routes of the object it returns are not followed")
            return
        where = row.s if body and c.s is not row.s and not c.s.t[body[0] - 1] == "{" else s
        own = self.guards(s, annos, "route")
        every = [guard(self.res, "ContainerRequestFilter", "app", "filter", self.bound()[""])] if self.bound().get("") and self.bound()[""].protects else []
        inner = self.judge.handler(self._whole(where, body, row)) if body else []
        params = self.params(s, paren)
        for prefix in prefixes:
            if prefix is None or path is None:
                self.res.skip("jax-rs", s, at, f"{'/'.join(verbs)} {row.name}.{name}", "the path is computed at run time")
                continue
            full, names = template(join(prefix if prefix.startswith("/") else "/" + prefix, path), "brace")
            types = {p["name"]: p["type"] for p in params if p["in"] == "path"}
            for p in names:
                p["type"] = types.get(p["name"], p["type"]) if p["type"] == "string" else p["type"]
            for verb in verbs:
                self.res.add(Route("jax-rs", verb, full, f"{row.name}.{name}", s.name, s.line(at), [dict(p) for p in names + [p for p in params if p["in"] != "path"]], every + (own or guards) + inner,
                                   f"{row.s.name}:{row.name}", body=(where, *body) if body else None, model=next((t for _, t in self.bodies(s, paren)), "")))

    def _whole(self, s, body, row):
        return Body(s, *body, mode="falls", ref=row.brace if s is row.s else None)

    def bodies(self, s, paren: int) -> list:
        """The one parameter without an annotation that is not injected holds the request body."""
        out = []
        for a, b in s.args(paren)[:40]:
            annos, j = s.decorators(a)
            while s.t[j] == "final":
                j += 1
            if not any(_last(x[0]) in _NO_BODY for x in annos):
                out.append((s.t[j], s.t[j + 2]) if s.t[j + 1] == ":" else (s.t[b - 1], s.t[j]))
        return out[:1]

    def params(self, s, paren: int) -> list:
        out = []
        for a, b in s.args(paren)[:40]:
            annos, j = s.decorators(a)
            while s.t[j] == "final":
                j += 1
            typ = s.t[j + 2] if s.t[j + 1] == ":" else s.t[j]
            for anno, at, _ in annos:
                if _last(anno) in _IN:
                    label = next((v for v in self.values(s, at, ("value",)) if v), s.t[b - 1])
                    out.append({"name": label, "in": _IN[_last(anno)], "type": type_name(typ) or "string", "required": _IN[_last(anno)] == "path"})
        for _, typ in self.bodies(s, paren):
            out += self.fields(typ)
        return out


# ── servlets ─────────────────────────────────────────────────────────────────

def _tag(text: str, name: str) -> list:
    return [m.strip() for m in re.findall(rf"<(?:\w{{1,20}}:)?{name}>([^<]{{0,500}})</", text)]


def _blocks(text: str, name: str) -> list:
    out, at = [], 0
    for m in re.finditer(rf"<(?:\w{{1,20}}:)?{name}>", text):
        if m.start() >= at:
            end = text.find(f"{name}>", m.end())
            at = end if end > 0 else len(text)
            out.append(text[m.end():at])
    return out[:2000]


class Servlets(JaxRs):
    def servlet_run(self) -> None:
        servlets: dict = {}                          # class -> [(pattern, s or None, i)]
        filters: list = []                           # (pattern, Guard)
        sources: dict = {}                           # class -> (s, brace, parent)
        for s in self.tree.find("java", r"\b(?:HttpServlet|WebServlet|WebFilter|doFilter|GenericServlet)\b"):
            for i in range(s.n):
                if s.t[i] != "class" or s.k[i + 1] != "i" or s.t[i - 1] == ".":
                    continue
                brace = next((x for x in range(i, min(i + 120, s.n)) if s.t[x] in ("{", ";")), -1)
                if brace < 0 or s.t[brace] != "{":
                    continue
                parent = next((s.dotted(x + 1)[0] for x in range(i, brace) if s.t[x] in ("extends", ":")), "")
                sources.setdefault(s.t[i + 1], (s, brace, _last(parent)))
                j = i
                while j > max(i - 120, 0) and s.t[j - 1] not in (";", "}", "{"):
                    j = s.m[j - 1] if 0 <= s.m[j - 1] < j - 1 else j - 1
                for x in range(j, i):
                    if s.t[x] in ("WebServlet", "WebFilter") and s.t[x - 1] in ("@", ".") and s.t[x + 1] == "(":
                        got = self.values(s, x + 1, ("value", "urlPatterns"))
                        if s.t[x] == "WebServlet":
                            servlets.setdefault(s.t[i + 1], []).extend((p, s, x) for p in got)
                        else:
                            filters += [(p, s.t[i + 1]) for p in got if p]
        rules: list = []
        for name, text in self.tree.config(r"(?:^|/)web\.xml$"):
            text = re.sub(r"<!--.*?-->", "", text[:2_000_000], flags=re.S)
            for kind, rows in (("servlet", servlets), ("filter", filters)):
                classes = {n: _last(c) for b in _blocks(text, kind) for n, c in zip(_tag(b, kind + "-name"), _tag(b, kind + "-class"))}
                for b in _blocks(text, kind + "-mapping"):
                    for n in _tag(b, kind + "-name")[:1]:
                        for p in _tag(b, "url-pattern"):
                            if kind == "filter":
                                filters.append((p, classes.get(n, n)))
                            elif classes.get(n, n) in sources:
                                servlets.setdefault(classes[n], []).append((p, None, 0))
            for b in _blocks(text, "security-constraint"):
                roles, verbs = _tag(b, "role-name"), _tag(b, "http-method")
                if "auth-constraint" not in b:
                    continue
                g = Guard(f"security-constraint ({', '.join(roles) or 'nobody'}) in web.xml", "app", "role", "body")
                rules += [(p, verbs, g) for p in _tag(b, "url-pattern")]
                if verbs:
                    self.res.lead_at("verb_tampering", "info", "Security constraint covers only some methods",
                                     f"{name}: the constraint on {', '.join(_tag(b, 'url-pattern')[:3])} names {', '.join(verbs[:6])}; every other method is not covered by it", name, 1, f"{verbs[0]} {(_tag(b, 'url-pattern') or ['?'])[0]}")
        around = [(p, g) for p, cls in filters for g in [self.filter(sources, cls)] if g]
        for cls, rows in sorted(servlets.items()):
            s, brace, _ = sources[cls]
            methods = self.does(sources, cls)
            for pattern, where, at in rows:
                if pattern is None:
                    self.res.skip("servlet", where or s, at, cls, "the path is computed at run time")
                    continue
                pattern = pattern if pattern[:1] in ("/", "*") else "/" + pattern
                path, params = template("/" + pattern.removeprefix("*").strip("/") if pattern.startswith("*.") else pattern, "brace")
                for name, (there, a, b, paren) in methods.items():
                    for verb in _DO[name]:
                        guards = [g for p, g in around if self.covers(p, pattern)] + [g for p, verbs, g in rules if self.covers(p, pattern) and (not verbs or verb in verbs)][:1]
                        guards += self.declared(s, brace) + self.judge.handler(Body(there, a, b, mode="falls", ref=brace if there is s else None))
                        self.res.add(Route("servlet", verb, path, f"{cls}.{name}", there.name, there.line(paren), [dict(p) for p in params] + self.taken(there, a, b, verb), guards, "servlets", body=(there, a, b)))

    def does(self, sources: dict, cls: str, depth: int = 0) -> dict:
        """``{method name: (src, a, b, token)}`` of the doX methods, those of a parent class in the tree included."""
        if cls not in sources or depth > 8:
            return {}
        s, brace, parent = sources[cls]
        out = self.does(sources, parent, depth + 1)
        for name in _DO:
            got = self.method_body(s, brace, name)
            if got:
                out[name] = (s, got.a, got.b, got.a - 1)
        if len(out) > 1:
            out.pop("service", None)
        return out

    def declared(self, s, brace: int) -> list:
        """``@ServletSecurity(@HttpConstraint(rolesAllowed = "x"))`` in front of the class."""
        for i in range(max(brace - 160, 0), brace):
            if s.t[i] == "ServletSecurity" and s.t[i + 1] == "(" and "rolesAllowed" in s.t[i:s.end(i + 1)]:
                return [Guard("@ServletSecurity", "class", "role", "body")]
        return []

    def filter(self, sources: dict, cls: str):
        if cls not in sources:
            g = guard(self.res, f"filter {cls}", "app", cls, None)
            return g if g.kind != "other" else None
        s, brace, _ = sources[cls]
        body = self.method_body(s, brace, "doFilter", "next") or self.method_body(s, brace, "doFilterInternal", "next")
        g = guard(self.res, f"filter {cls}", "app", cls, self.judge.judge(body)) if body else None
        return g if g and g.kind != "other" else None

    @staticmethod
    def covers(pattern: str, path: str) -> bool:
        """Servlet patterns: exact, ``/prefix/*`` and ``*.ext``."""
        if pattern.startswith("*."):
            return path.endswith(pattern[1:])
        stem = pattern.removesuffix("/*")
        return pattern == path or pattern in ("/*", "/") or pattern.endswith("/*") and (path.startswith(stem + "/") or path == stem or ant(stem + "/**", path))

    def taken(self, s, a: int, b: int, verb: str) -> list:
        where = {"getParameter": "query" if verb == "GET" else "body", "getParameterValues": "query" if verb == "GET" else "body", "getHeader": "header", "getPart": "body"}
        out = {(where[s.t[i]], s.t[i + 2]): 1 for i in range(a, min(b, a + 4000)) if s.t[i] in where and s.t[i + 1] == "(" and s.k[i + 2] == "s"}
        return [{"name": n, "in": w, "type": "string", "required": False} for w, n in list(out)[:60]]


def extract(tree, res: Result) -> list:
    rest = Servlets(tree, res)
    rest.run()
    rest.servlet_run()
    return []
