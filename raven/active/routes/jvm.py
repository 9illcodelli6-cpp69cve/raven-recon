"""Spring MVC and WebFlux controllers in Java and Kotlin, with the rules of the security configuration."""
from __future__ import annotations

import posixpath
import re

from .behaviour import Body, Judge
from .model import ANY, METHODS, Guard, Result, Route, join, kind_of, template, type_name

_MAPPINGS = {f"{m.capitalize()}Mapping": (m,) for m in ("GET", "POST", "PUT", "PATCH", "DELETE")} | {"RequestMapping": ()}
_MODS = frozenset("public private protected static final abstract open override suspend default synchronized data sealed inline internal".split())
_IN = {"PathVariable": "path", "RequestParam": "query", "RequestHeader": "header", "CookieValue": "cookie", "RequestPart": "body"}
_MATCHERS = frozenset(("requestMatchers", "antMatchers", "mvcMatchers", "pathMatchers", "anyRequest", "anyExchange"))
_QUIET = re.compile(r"^(?:Rest|Request|Response|Cross|Operation|Api|Tag|Parameter|Schema|Security(?:Requirement|Scheme)|Slf4j|Required|All|No)|Mapping$|Controller$")


def granted(s, annos: list, level: str) -> list:
    out = []
    for name, paren, _ in annos:
        last = name.rpartition(".")[2]
        text = s.raw(paren + 1, s.end(paren), 100) if paren >= 0 else ""
        if last in ("PreAuthorize", "PostAuthorize"):
            kind = "public" if "permitAll" in text or "isAnonymous" in text else "role" if re.search(r"has|@", text) else "auth"
        elif last in ("Secured", "RolesAllowed", "DenyAll"):
            kind = "role"
        elif last == "PermitAll":
            kind = "public"
        else:
            kind = "other" if _QUIET.search(last) else kind_of(last)
            if kind == "other":
                continue
        out.append(Guard.of(f"@{last}" + (f"({text})" if text else ""), level, kind))
    return out


class Type:
    """A class or interface with its mapped methods."""

    def __init__(self, s, name, annos, brace, line_at):
        self.s, self.name, self.annos, self.brace, self.at = s, name, annos, brace, line_at
        self.parents: list = []
        self.methods: list = []                     # (name, annotations, "(" of the parameters, body range or None)


def ant(pattern: str, path: str) -> bool:
    """Whether a Spring path pattern matches a route path. A ``{name}`` of the route only meets a wildcard."""
    pat, seg = [p for p in pattern.split("/") if p], [p for p in path.split("/") if p]
    i = j = 0
    star = mark = -1
    while j < len(seg):
        if i < len(pat) and pat[i] == "**":
            star, mark = i, j
            i += 1
        elif i < len(pat) and _segment(pat[i], seg[j]):
            i, j = i + 1, j + 1
        elif star >= 0:
            mark += 1
            i, j = star + 1, mark
        else:
            return False
    return all(p == "**" for p in pat[i:])


def _segment(p: str, s: str) -> bool:
    if p == s or p == "*" or p.startswith("{") and p.endswith("}"):
        return True
    return "*" in p and p.count("*") < 4 and not s.startswith("{") and re.fullmatch(re.escape(p).replace(r"\*", ".*"), s[:200]) is not None


class Spring:
    def __init__(self, tree, res: Result):
        self.tree, self.res = tree, res
        self.types: dict = {}
        self.rules: list = []
        self.fields_of: dict = {}
        self.judge = Judge(self.resolve)

    def resolve(self, body: Body, i: int, first: int):
        """A method of the same class, called by its bare name or on ``this``."""
        s = body.src
        if s.t[i - 1] in (".", "::") and s.t[i - 2] != "this" or not body.ref:
            return None
        return self.method_body(s, body.ref, s.t[i])

    def method_body(self, s, brace: int, name: str, mode: str = "falls"):
        """Body of the method ``name`` of the class whose ``{`` is at ``brace``."""
        key = ("methods", s.name, brace)
        if key not in self.tree.cache:
            rows = self.tree.cache[key] = {}
            for i in range(brace + 1, s.end(brace)):
                if s.t[i + 1] == "(" and s.up[i] == brace and s.k[i] == "i" and s.k[i - 1] in "ip" and s.t[i - 1] not in (".", "=", "("):
                    j = s.end(i + 1) + 1
                    while j < i + 400 and s.t[j] not in ("{", ";", "=", "}", ""):
                        j += 1
                    if s.t[j] == "{":
                        rows.setdefault(s.t[i], (i + 1, j))
        if name not in self.tree.cache[key]:
            return None
        paren, j = self.tree.cache[key][name]
        return Body(s, j + 1, s.end(j), tuple(s.t[b - 1] for _, b in s.args(paren)), mode, brace, name)

    # ── reading ──────────────────────────────────────────────────────────────

    def marked(self, annos: list) -> bool:
        """Whether a method with these annotations is a handler."""
        return any(a[0].rpartition(".")[2] in _MAPPINGS for a in annos)

    def read(self, s) -> None:
        open_types: dict = {}
        i = 0
        t, k = s.t, s.k
        while i < s.n:
            if t[i] in ("class", "interface") and k[i] == "i" and k[i + 1] == "i" and t[i - 1] not in (".", "::"):
                self._type(s, i, [], open_types)
            if t[i] != "@" or k[i + 1] != "i":
                i += 1
                continue
            annos, j = s.decorators(i)
            start = i
            i = max(j, i + 1)
            while t[j] in _MODS:
                j += 1
            if t[j] in ("class", "interface"):
                self._type(s, j, annos, open_types)
                i = j + 1
                continue
            owner = open_types.get(s.up[start])
            if owner is None or not self.marked(annos):
                continue
            stop = j + 60
            while j < stop and t[j] not in ("(", ";", "{", "}", "=", ""):
                j = s.skip_generic(j) if t[j] == "<" and s.skip_generic(j) > j else j + 1
            if t[j] != "(" or k[j - 1] != "i":
                continue
            body = s.end(j) + 1
            while body < j + 4000 and t[body] not in ("{", ";", "=", "@", "}", ""):
                body = s.skip_generic(body) if t[body] == "<" and s.skip_generic(body) > body else body + 1
            rng = (body + 1, s.end(body)) if t[body] == "{" else None
            if t[body] == "=":                       # Kotlin: fun f() = expression
                end = body + 1
                while end < s.n and not (s.first[end] and t[end] in ("@", "}", "fun")):
                    end = s.m[end] + 1 if s.m[end] > end else end + 1
                rng = (body + 1, end)
            owner.methods.append((t[j - 1], annos, j, rng))
            i = j + 1

    def _type(self, s, j: int, annos: list, open_types: dict) -> None:
        brace = j + 2
        parents = []
        while brace < j + 300 and s.t[brace] not in ("{", ";", "", "@", "class", "fun"):
            if s.t[brace] in ("extends", "implements", ":", ",") and s.k[brace + 1] == "i":
                parents.append(s.dotted(brace + 1)[0].rpartition(".")[2])
            brace = s.m[brace] + 1 if s.m[brace] > brace else s.skip_generic(brace) if s.t[brace] == "<" and s.skip_generic(brace) > brace else brace + 1
        if s.t[brace] == "{" and brace not in open_types:
            row = Type(s, s.t[j + 1], annos, brace, j)
            row.parents = parents
            open_types[brace] = row
            self.types.setdefault(row.name, row)

    def values(self, s, paren: int, names: tuple) -> list:
        """Strings of an annotation attribute, None for one that is not constant."""
        if paren < 0:
            return []
        plain = s.plain_args(paren) if "value" in names else []
        got = s.named_arg(paren, names)
        rows = [got] if got else plain
        out = []
        for a, b in rows:
            if s.t[a] in ("{", "[") or s.t[a] == "arrayOf":
                out += [self.tree.string(s, *r) for r in s.args(a if s.t[a] != "arrayOf" else a + 1)]
            else:
                out.append(self.tree.string(s, a, b))
        return out

    # ── security configuration ───────────────────────────────────────────────

    def security(self) -> None:
        ends = 0
        for s in self.tree.find("java", r"\b(?:authorizeHttpRequests|authorizeRequests|authorizeExchange)\b"):
            for i in range(s.n):
                if s.t[i] not in _MATCHERS or s.t[i + 1] != "(" or s.k[i] != "i":
                    continue
                close = s.end(i + 1)
                ends += s.t[i].startswith("any")
                if s.t[close + 1] != "." or s.t[close + 3] != "(":
                    continue
                act, text = s.t[close + 2], s.raw(close + 4, s.end(close + 3), 60)
                kind = {"permitAll": "public", "anonymous": "public", "authenticated": "auth", "fullyAuthenticated": "auth", "rememberMe": "auth"}.get(act, "role" if act.startswith(("has", "deny", "access")) else "")
                if not kind:
                    continue
                method, paths, known = "", [], True
                for a, b in s.args(i + 1):
                    words = [s.t[x] for x in range(a, b) if s.k[x] == "s"]
                    if s.t[a] == "HttpMethod":
                        method = s.t[a + 2]
                    elif words:
                        paths += words
                    else:
                        got = self._array(s, s.t[b - 1])
                        known = known and bool(got)
                        paths += got
                if not known:
                    self.res.note(f"spring: a security rule at {s.name}:{s.line(i)} uses paths the tool cannot read")
                self.rules.append((method, None if s.t[i].startswith("any") or method and not paths and known else paths, Guard(f"{act}({text}) in {posixpath.basename(s.name)}", "app", kind)))
        if ends > 1:
            self.res.note("spring: several security filter chains were found; their path rules are not applied to the routes")
            self.rules = []
        elif self.rules:
            self.res.note(f"spring: path rules of the security configuration are applied in order ({len(self.rules)} rules)")

    def _array(self, s, name: str) -> list:
        """Strings of an array constant of the same file."""
        rows = self.tree.cache.get(("arrays", s.name))
        if rows is None:
            rows = self.tree.cache["arrays", s.name] = {}
            for i in range(s.n):
                if s.k[i] == "i" and s.t[i + 1] in ("=", ":"):
                    brace = next((x for x in range(i + 2, i + 12) if s.t[x] in ("{", "(", ";")), -1)
                    if brace > 0 and s.m[brace] > brace:
                        rows.setdefault(s.t[i], [s.t[x] for x in range(brace, min(s.m[brace], brace + 400)) if s.k[x] == "s"])
        return rows.get(name, [])

    def rule(self, method: str, path: str) -> list:
        for verb, paths, guard in self.rules:
            if (not verb or verb == method) and (paths is None or any(ant(p, path) for p in paths)):
                return [guard]
        return []

    # ── output ───────────────────────────────────────────────────────────────

    def contexts(self) -> list:
        out = []
        for name, text in self.tree.config(r"application[\w.-]*\.(?:properties|ya?ml)$"):
            m = re.search(r"^[ \t]*(?:server\.(?:servlet\.)?context-path|spring\.webflux\.base-path|context-path|base-path)[ \t]*[=:][ \t]*[\"']?(/[\w/.-]{1,100})", text, re.M)
            if m:
                out.append((name.rpartition("src/main/")[0], m[1]))
                self.res.note(f"spring: context path {m[1]} from {name}")
        return sorted(set(out), key=lambda r: -len(r[0]))

    def run(self) -> None:
        for s in self.tree.find("java", r"@(?:\w+\.)*(?:RestController|Controller|RequestMapping|(?:Get|Post|Put|Patch|Delete)Mapping)\b"):
            self.read(s)
        if not self.types:
            return
        self.security()
        contexts = self.contexts()
        for row in sorted(self.types.values(), key=lambda r: (r.s.name, r.at)):
            if not any(a[0].rpartition(".")[2] in ("RestController", "Controller") for a in row.annos):
                continue
            context = next((p for root, p in contexts if row.s.name.startswith(root)), "")
            done: set = set()
            chain, todo = [], [row]
            while todo and len(chain) < 20:
                c = todo.pop(0)
                if c not in chain:
                    chain.append(c)
                    todo += [self.types[p] for p in c.parents if p in self.types]
            prefixes = next((v for c in chain for v in [self._prefix(c)] if v is not None), [""])
            guards = next((g for c in chain for g in [granted(c.s, c.annos, "class")] if g), [])
            for c in chain:
                for name, annos, paren, body in c.methods:
                    if (name, len(c.s.args(paren))) in done:
                        continue
                    done.add((name, len(c.s.args(paren))))
                    self.method(row, c, name, annos, paren, body, prefixes, guards, context)

    def _prefix(self, c: Type):
        for name, paren, _ in c.annos:
            if name.rpartition(".")[2] == "RequestMapping":
                return self.values(c.s, paren, ("value", "path")) or [""]
        return None

    def method(self, row, c, name, annos, paren, body, prefixes, guards, context) -> None:
        s = c.s
        own = granted(s, annos, "route")
        inner = self.judge.handler(Body(s, *body, mode="falls", ref=c.brace)) if body else []
        for anno, at_paren, at in annos:
            verbs = _MAPPINGS.get(anno.rpartition(".")[2])
            if verbs is None:
                continue
            if not verbs:
                got = s.named_arg(at_paren, ("method",))
                verbs = tuple(s.t[x] for x in range(*got) if s.t[x] in METHODS) if got else ()
                verbs = verbs or (ANY,)
            params = self.params(s, paren)
            for prefix in prefixes:
                for path in self.values(s, at_paren, ("value", "path")) or [""]:
                    if prefix is None or path is None:
                        self.res.skip("spring", s, at, s.raw(at, s.end(at_paren) + 1), "the path is computed at run time")
                        continue
                    plain, names = template(join("/" + prefix.strip("/") if prefix.strip("/") else "", path) if path else "/" + prefix.strip("/"), "brace")
                    full = join(context, plain) if context else plain
                    types = {p["name"]: p["type"] for p in params if p["in"] == "path"}
                    for p in names:
                        p["type"] = types.get(p["name"], p["type"]) if p["type"] == "string" else p["type"]
                    rows = names + [p for p in params if p["in"] != "path"]
                    for verb in verbs:
                        # A method annotation replaces the one of the class.
                        mine = (own or guards) + inner
                        self.res.add(Route("spring", verb, full, f"{row.name}.{name}", s.name, s.line(at), [dict(p) for p in rows],
                                           mine + self.rule(verb, plain), f"{row.s.name}:{row.name}", body=(s, *body) if body else None,
                                           model=next((typ for _, typ in self.bodies(s, paren)), "")))

    def bodies(self, s, paren: int) -> list:
        """``(name, type)`` of the parameters a request body is read into."""
        out = []
        for a, b in s.args(paren)[:40]:
            annos, j = s.decorators(a)
            while s.t[j] in _MODS:
                j += 1
            if any(x[0].rpartition(".")[2] in ("RequestBody", "ModelAttribute") for x in annos):
                out.append((s.t[j], s.t[j + 2]) if s.t[j + 1] == ":" else (s.t[b - 1], s.t[j]))
        return out

    def params(self, s, paren: int) -> list:
        out = []
        for a, b in s.args(paren)[:40]:
            annos, j = s.decorators(a)
            while s.t[j] in _MODS:
                j += 1
            kotlin = s.t[j + 1] == ":"
            name = s.t[j] if kotlin else s.t[b - 1]
            typ = s.t[j + 2] if kotlin else s.t[j]
            for anno, at, _ in annos:
                last = anno.rpartition(".")[2]
                if last in _IN:
                    label = next((v for v in self.values(s, at, ("value", "name")) if v), name)
                    need = not (at >= 0 and ("false" in s.t[at:s.end(at)] or "defaultValue" in s.t[at:s.end(at)]))
                    out.append({"name": label, "in": _IN[last], "type": type_name(typ) or "string", "required": need})
                elif last in ("RequestBody", "ModelAttribute"):
                    out += self.fields(typ)
        return out

    def fields(self, name: str) -> list:
        """Properties of a request class: fields, record components or Kotlin constructor properties."""
        if not self.fields_of:
            self.fields_of[""] = []
            for file, text in self.tree.texts.items():
                if file.endswith((".java", ".kt")):
                    for word in re.findall(r"\b(?:class|record)\s{1,9}(\w{1,100})", text):
                        self.fields_of.setdefault("file:" + word, file)
        if name not in self.fields_of:
            file = self.fields_of.get("file:" + name)
            s = self.tree.src(file) if file else None
            rows = []
            at = next((i for i in range(s.n) if s.t[i] in ("class", "record") and s.t[i + 1] == name), -1) if s else -1
            if at >= 0:
                if s.t[at + 2] == "(":
                    for a, b in s.args(at + 2)[:60]:
                        j = s.decorators(a)[1]
                        j += s.t[j] in ("val", "var", "private")
                        j += s.t[j] in ("val", "var")
                        kotlin = s.t[j + 1] == ":"
                        rows.append((s.t[j] if kotlin else s.t[b - 1], s.t[j + 2] if kotlin else s.t[j]))
                else:
                    brace = next((x for x in range(at, min(at + 80, s.n)) if s.t[x] == "{"), -1)
                    i = brace + 1
                    while brace > 0 and i < s.end(brace) and len(rows) < 60:
                        if s.t[i] in (";", "=") and s.k[i - 1] == "i" and s.t[i - 2] not in (".", "return", "package", "import") and (s.k[i - 2] == "i" or s.t[i - 2] == ">"):
                            head = range(max(brace, i - 12), i)
                            if "static" not in [s.t[x] for x in head if s.line(x) == s.line(i)]:
                                rows.append((s.t[i - 1], s.t[i - 2]))
                            while s.t[i] not in (";", ""):
                                i = s.m[i] + 1 if s.m[i] > i else i + 1
                        i = s.m[i] + 1 if s.m[i] > i else i + 1
            self.fields_of[name] = [{"name": n, "in": "body", "type": type_name(t) or "string", "required": False} for n, t in rows]
        return self.fields_of[name]


def extract(tree, res: Result) -> list:
    Spring(tree, res).run()
    return []
