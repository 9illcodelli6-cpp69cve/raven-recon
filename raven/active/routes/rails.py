"""Ruby on Rails: the routing DSL (resources, namespace, scope, member, concerns, draw) and controller callbacks."""
from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field, replace

from .behaviour import Body, Judge, guard
from .model import ANY, MAX_ROUTES, METHODS, Guard, Result, Route, join, kind_of, template

_VERBS = {m.lower(): m for m in METHODS}
_ACTIONS = (("index", "GET", False, ""), ("create", "POST", False, ""), ("new", "GET", False, "new"), ("edit", "GET", True, "edit"),
            ("show", "GET", True, ""), ("update", "PATCH", True, ""), ("update", "PUT", True, ""), ("destroy", "DELETE", True, ""))
_BEFORE = frozenset(("before_action", "prepend_before_action", "append_before_action", "before_filter", "skip_before_action", "skip_before_filter"))
MAX_NEST = 30


def _snake(name: str) -> str:
    name = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", name.replace("::", "/").replace(".", "/"))
    return re.sub(r"([a-z\d])([A-Z])", r"\1_\2", name).lower()


def _singular(word: str) -> str:
    if word.endswith("ies") and len(word) > 4:
        return word[:-3] + "y"
    if re.search(r"(?:ss|x|ch|sh)es$", word):
        return word[:-2]
    return word[:-1] if word.endswith("s") and not word.endswith(("ss", "us", "is")) else word


@dataclass(frozen=True)
class Ctx:
    """Where in the nested DSL a statement stands."""

    path: object = ""                       # None once a prefix is computed
    module: str = ""
    controller: str = ""
    guards: tuple = ()
    resource: dict = field(default_factory=dict)     # controller, base path, member path, nested path
    shallow: bool = False
    root: object = ""                       # prefix without the parent resources, for shallow routes
    on: str = ""                            # member | collection


class Rails:
    def __init__(self, tree, res: Result):
        self.tree, self.res = tree, res
        self.concerns: dict = {}
        self.active: set = set()                    # concerns and route files being read
        self.controllers: dict = {}
        self.visits = 0
        self.judge = Judge(lambda body, i, first: self._body(body.ref, body.src.t[i]) if body.src.t[i - 1] != "." else None)
        self.by_path = {}
        for name in tree.texts:
            if name.endswith("_controller.rb"):
                self.by_path.setdefault(name.rpartition("controllers/")[2].removesuffix("_controller.rb"), name)

    # ── statements ───────────────────────────────────────────────────────────

    def statement(self, s, i: int, end: int) -> tuple:
        """``(positional ranges, options, block range or None, next index)`` of the call at ``i``."""
        j = i + 1
        args: list = []
        if s.t[j] == "(" and s.m[j] > j:
            args, j = s.args(j), s.m[j] + 1
        start = j
        block = None
        while j < end and not (s.first[j] and s.t[j - 1] not in (",", "=>", ":", "|", "&&", "||", "\\")) and s.t[j] != ";":
            x = s.t[j]
            if x == "do" and s.k[j] == "i" or x == "{" and (j == start or s.t[j - 1] not in (",", "=>", ":", "(", "->", "=") and not (s.t[j - 1] == ")" and s.t[s.m[j - 1] - 1] == "->")):
                block = (j + 1, s.end(j))
                break
            j = s.m[j] + 1 if s.m[j] > j else j + 1
        if j > start:
            args = args + s.split(start, j)
        plain, opts = [], {}
        for a, b in args:
            x = a + 1
            while x < b and not (s.t[x] in ("if", "unless") and s.k[x] == "i" and s.t[x + 1] != ":"):
                x = s.m[x] + 1 if s.m[x] > x else x + 1
            b = min(x, b)                                 # get "/x", to: "a#b" if condition
            if s.t[a] == "{" and len(args) < 3:
                args += s.args(a)
            elif s.k[a] in "is" and s.t[a + 1] == ":" and b > a + 2:
                opts[s.t[a]] = (a + 2, b)
            elif s.k[a] == "y" and s.t[a + 1] == "=>":
                opts[s.t[a]] = (a + 2, b)
            elif s.t[a] in ("if", "unless") and s.k[a] == "i":
                break
            else:
                arrow = next((x for x in range(a, min(b, a + 30)) if s.t[x] == "=>"), -1)
                if arrow > 0:
                    plain.append((a, arrow))
                    opts["to"] = (arrow + 1, b)
                else:
                    plain.append((a, b))
        return plain, opts, block, block[1] + 1 if block else max(j, i + 1)

    def words(self, s, rng) -> list:
        return [s.t[x] for x in range(*rng) if s.k[x] in "sy"] if rng else []

    def text(self, s, rng):
        return self.tree.string(s, *rng) if rng else None

    # ── routing DSL ──────────────────────────────────────────────────────────

    def block(self, s, a: int, b: int, ctx: Ctx, depth: int = 0) -> None:
        self.visits += 1
        if depth > MAX_NEST or self.visits > 20_000 or len(self.res.routes) >= MAX_ROUTES:
            return
        i = a
        while i < b:
            x = s.t[i]
            if s.k[i] != "i" or not (s.first[i] or s.t[i - 1] in ("do", "{", ";", "|", "then") or i == a):
                if s.t[i] in ("do", "{") and s.m[i] > i and s.t[i - 1] not in ("->", ")", ",", ":"):      # %w[a b].each do |name|
                    self.block(s, i + 1, s.m[i], ctx, depth + 1)
                i = s.m[i] + 1 if s.m[i] > i else i + 1
                continue
            if x in ("if", "unless") and s.m[i] > i:
                self.block(s, i + 1, s.m[i], ctx, depth + 1)
                i = s.m[i] + 1
                continue
            handler = getattr(self, "do_" + x, None) if x in _DSL else None
            if x in _VERBS or x == "match":
                handler = self.verb
            if handler is None:
                if x in ("def", "class", "module") and s.m[i] > i:
                    i = s.m[i]
                i += 1
                continue
            plain, opts, inner, after = self.statement(s, i, b)
            handler(s, i, plain, opts, inner, ctx, depth)
            i = after

    def prefixed(self, ctx: Ctx, path, text="", s=None, i=0) -> Ctx:
        base = ctx.resource.get("nested", ctx.path) if ctx.resource else ctx.path
        new = None if base is None or path is None else join(base, path)
        return replace(ctx, path=new, resource={}, root=None if ctx.root is None or path is None else join(ctx.root, path), on="")

    def do_namespace(self, s, i, plain, opts, inner, ctx, depth) -> None:
        name = self.text(s, plain[0]) if plain else None
        path = self.text(s, opts["path"]) if "path" in opts else name
        module = (self.text(s, opts["module"]) or "") if "module" in opts else name or ""
        if inner:
            self.block(s, *inner, replace(self.prefixed(ctx, path), module=posixpath.join(ctx.module, module), controller=""), depth + 1)

    def do_scope(self, s, i, plain, opts, inner, ctx, depth) -> None:
        new = ctx
        for rng in plain:
            new = self.prefixed(new, self.text(s, rng))
        if "path" in opts:
            new = self.prefixed(new, self.text(s, opts["path"]))
        if "module" in opts:
            new = replace(new, module=posixpath.join(ctx.module, self.text(s, opts["module"]) or ""))
        if "controller" in opts:
            new = replace(new, controller=self.text(s, opts["controller"]) or "")
        if "shallow" in opts:
            new = replace(new, shallow=True)
        if "constraints" in opts:
            new = replace(new, guards=new.guards + self.constraint(s, opts["constraints"]))
        if inner:
            self.block(s, *inner, new, depth + 1)

    def constraint(self, s, rng) -> tuple:
        names = [s.t[x] for x in range(*rng) if s.k[x] == "i" and kind_of(s.t[x]) in ("auth", "role")]
        return (Guard(f"constraints {names[0]}", "router", kind_of(names[0])),) if names else ()

    def do_constraints(self, s, i, plain, opts, inner, ctx, depth) -> None:
        guards = tuple(g for rng in plain for g in self.constraint(s, rng))
        if inner:
            self.block(s, *inner, replace(ctx, guards=ctx.guards + guards), depth + 1)

    def do_authenticate(self, s, i, plain, opts, inner, ctx, depth) -> None:
        name = f"{s.t[i]} {s.raw(*plain[0]) if plain else ''}".strip()
        if inner:
            self.block(s, *inner, replace(ctx, guards=ctx.guards + (Guard(name, "router", "auth"),)), depth + 1)

    do_authenticated = do_authenticate

    def do_controller(self, s, i, plain, opts, inner, ctx, depth) -> None:
        if inner and plain:
            self.block(s, *inner, replace(ctx, controller=self.text(s, plain[0]) or ""), depth + 1)

    def do_shallow(self, s, i, plain, opts, inner, ctx, depth) -> None:
        if inner:
            self.block(s, *inner, replace(ctx, shallow=True), depth + 1)

    def do_member(self, s, i, plain, opts, inner, ctx, depth) -> None:
        if inner:
            self.block(s, *inner, replace(ctx, on=s.t[i]), depth + 1)

    do_collection = do_member

    def do_concern(self, s, i, plain, opts, inner, ctx, depth) -> None:
        if plain and inner:
            self.concerns[self.text(s, plain[0])] = (s, *inner)

    def do_concerns(self, s, i, plain, opts, inner, ctx, depth) -> None:
        for rng in plain:
            for name in self.words(s, rng):
                self.concern(name, ctx, depth)

    def concern(self, name: str, ctx, depth: int) -> None:
        if name in self.concerns and name not in self.active:      # one that includes itself would never end
            self.active.add(name)
            self.block(*self.concerns[name], ctx, depth + 1)
            self.active.discard(name)

    def do_draw(self, s, i, plain, opts, inner, ctx, depth) -> None:
        name = self.text(s, plain[0]) if plain else None
        top = s.name.rpartition("config/")[0]
        src = self.tree.src(f"{top}config/routes/{name}.rb") if name else None
        if src and src.name not in self.active:
            self.active.add(src.name)
            self.block(src, 0, src.n, ctx, depth + 1)
            self.active.discard(src.name)
        elif name and not src:
            self.res.skip("rails", s, i, f"draw {name}", "the route file was not found")

    def do_devise_for(self, s, i, plain, opts, inner, ctx, depth) -> None:
        self.res.note(f"rails: devise_for {s.raw(*plain[0]) if plain else ''} adds its own sign-in, registration and password routes ({s.name}:{s.line(i)})")

    def do_mount(self, s, i, plain, opts, inner, ctx, depth) -> None:
        where = opts.get("at") or opts.get("to")
        if plain and where:
            self.emit(s, i, (ANY,), ctx, self.text(s, where), s.raw(*plain[0]), "", "", s.raw(*where))

    def do_root(self, s, i, plain, opts, inner, ctx, depth) -> None:
        self.emit(s, i, ("GET",), ctx, "", *self.target(ctx, self.text(s, opts.get("to") or (plain[0] if plain else None)), ""))

    def _resource(self, s, i, plain, opts, inner, ctx, depth, many: bool) -> None:
        only, skip = self.words(s, opts.get("only")) if "only" in opts else None, self.words(s, opts.get("except"))
        for rng in plain:
            name = self.text(s, rng)
            if name is None:
                self.res.skip("rails", s, i, s.raw(*rng), "the resource name is computed at run time")
                continue
            path = self.text(s, opts["path"]) if "path" in opts else name
            param = self.text(s, opts["param"]) if "param" in opts else "id"
            controller = (self.text(s, opts["controller"]) if "controller" in opts else None) or (name if many else name + "s" if not name.endswith("s") else name)
            module = posixpath.join(ctx.module, self.text(s, opts["module"]) or "") if "module" in opts else ctx.module
            shallow = ctx.shallow or "shallow" in opts
            base = self.prefixed(ctx, path).path
            short = None if ctx.root is None or path is None else join(ctx.root, path)
            top = short if ctx.shallow and ctx.resource else base
            one = top if not many else None if top is None else join(top, ":" + str(param))
            nested = top if not many else None if top is None else join(top, f":{_singular(name.rpartition('/')[2])}_{param}")
            full = posixpath.join(module, controller.lstrip("/"))
            for action, verb, member, tail in _ACTIONS:
                if not many and action == "index" or only is not None and action not in only or action in skip:
                    continue
                at = (one if member else base)
                self.emit(s, i, (verb,), replace(ctx, path=at, resource={}, on=""), tail, f"{full}#{action}", full, action)
            new = replace(ctx, module=module, controller=controller, shallow=shallow, on="",
                          resource={"controller": full, "base": base, "one": one, "nested": nested, "many": many}, path=nested)
            for word in self.words(s, opts.get("concerns")):
                self.concern(word, new, depth)
            if inner:
                self.block(s, *inner, new, depth + 1)

    def do_resources(self, *a) -> None:
        self._resource(*a, many=True)

    def do_resource(self, *a) -> None:
        self._resource(*a, many=False)

    def target(self, ctx: Ctx, to, path: str) -> tuple:
        """``(handler text, controller path, action)``."""
        if to and "#" in to:
            ctrl, _, action = to.partition("#")
            full = posixpath.join(ctx.module, ctrl) if ctrl and not ctrl.startswith("/") else ctrl.lstrip("/") or ctx.controller
            return f"{full}#{action}", full, action
        if to and ctx.controller:
            return f"{posixpath.join(ctx.module, ctx.controller)}#{to}", posixpath.join(ctx.module, ctx.controller), to
        parts = [p for p in path.split("/") if p and ":" not in p]
        if len(parts) >= 2 and not ctx.controller:
            full = posixpath.join(ctx.module, *parts[:-1])
            return f"{full}#{parts[-1]}", full, parts[-1]
        if ctx.controller and parts:
            full = ctx.resource.get("controller") or posixpath.join(ctx.module, ctx.controller)
            return f"{full}#{parts[-1]}", full, parts[-1]
        return to or "", "", ""

    def verb(self, s, i, plain, opts, inner, ctx, depth) -> None:
        x = s.t[i]
        via = [w.upper() for w in self.words(s, opts.get("via"))]
        methods = (_VERBS[x],) if x in _VERBS else tuple(v for v in via if v in METHODS) or (ANY,)
        on = ctx.on or next(iter(self.words(s, opts.get("on"))), "")
        r = ctx.resource
        if r:
            ctx = replace(ctx, path=r["one"] if on == "member" else r["base"] if on == "collection" else r["nested"], resource={"controller": r["controller"]})
        for rng in plain:
            path = self.text(s, rng)
            to = self.text(s, opts["to"]) if "to" in opts else None
            if "action" in opts:
                to = self.text(s, opts["action"])
            if "controller" in opts:
                ctrl = self.text(s, opts["controller"]) or ""
                to = f"{ctrl}#{to or path}"
            if "to" in opts and to is None:                   # redirect(...), a Rack app or a lambda
                to = s.raw(*opts["to"])
                self.emit(s, i, methods, ctx, path, to, "", "", s.raw(*rng))
                continue
            self.emit(s, i, methods, ctx, path, *self.target(ctx, to, path or ""), s.raw(*rng))

    def _body(self, methods: dict, name: str):
        row = (methods or {}).get(name)
        return Body(*row, mode="falls", ref=methods, name=name) if row else None

    def emit(self, s, i, methods, ctx: Ctx, tail, shown: str, controller: str, action: str, text: str = "") -> None:
        if tail is None or ctx.path is None:
            self.res.skip("rails", s, i, f"{'/'.join(methods)} {text or tail}", "the path is computed at run time")
            return
        path, params = template(join(ctx.path, tail) if tail else ctx.path or "/", "colon")
        path = path if path.startswith("/") else "/" + path
        guards, reads, group, blind = list(ctx.guards), [], "", ""
        if controller:
            found = self.callbacks(controller)
            group = found["file"] or "controller " + controller
            blind = found["blind"] or "" if found["file"] else "the controller was not found in the tree"
            guards += self.applied(found, action)
            body = found["actions"].get(action)
            if body:
                guards += self.judge.handler(Body(*body, mode="falls", ref=found.get("methods")))
                reads = self.reads(*body, methods[0])
        for method in methods:
            known = {p["name"] for p in params}
            self.res.add(Route("rails", method, path, shown, s.name, s.line(i), [dict(p) for p in params] + [p for p in reads if p["name"] not in known], list(guards), group, blind=blind,
                               body=found["actions"].get(action) if controller else None))

    # ── controllers ──────────────────────────────────────────────────────────

    def callbacks(self, path: str, depth: int = 0) -> dict:
        """Callbacks (parents first) and action bodies of a controller, by its path."""
        if path in self.controllers:
            return self.controllers[path]
        out = {"file": "", "rows": [], "actions": {}, "blind": ""}
        self.controllers[path] = out
        name = self.by_path.get(path)
        src = self.tree.src(name) if name else None
        if src is None or depth > 12:
            return out
        out["file"] = name
        self.read_class(src, out, posixpath.dirname(path), depth)
        return out

    def read_class(self, s, out: dict, folder: str, depth: int) -> None:
        hidden = False
        for i in range(s.n):
            x = s.t[i]
            if s.k[i] != "i":
                continue
            if x == "class" and s.k[i + 1] == "i" and not out.get("parent"):
                name, j = s.dotted(i + 1)
                if s.t[j] == "<" and s.k[j + 1] == "i":
                    parent = _snake(s.dotted(j + 1)[0].lstrip(".")).removesuffix("_controller")
                    out["parent"] = parent
                    for cand in (posixpath.join(folder, parent), parent):
                        if cand in self.by_path:
                            up = self.callbacks(cand, depth + 1)
                            out["rows"] = list(up["rows"]) + out["rows"]
                            out["actions"] = {**up["actions"], **out["actions"]}
                            out["blind"] = up["blind"]
                            out["methods"] = {**up.get("methods", {}), **out.get("methods", {})}
                            break
                    else:
                        if not parent.startswith("action_controller/"):
                            out["blind"] = f"the parent class {s.dotted(j + 1)[0]} was not found in the tree"
            elif x in ("include", "extend") and s.first[i] and s.k[i + 1] == "i":
                mixin = _snake(s.dotted(i + 1)[0])
                file = next((n for n in (f"{p}{mixin}.rb" for p in ("app/controllers/concerns/", "app/controllers/", "lib/")) if n in self.tree.texts), None)
                src = self.tree.src(file) if file else None
                if src and depth < 10:
                    self.read_class(src, out, folder, depth + 5)
                elif kind_of(mixin.rpartition("/")[2]) == "auth" and not src:
                    self.res.note(f"rails: {s.name} includes {s.dotted(i + 1)[0]}, which was not found in the tree; it may authenticate")
            elif x in _BEFORE:
                plain, opts, block, _ = self.statement(s, i, s.n)
                names = [w for rng in plain for w in self.words(s, rng)]
                only = self.words(s, opts["only"]) if "only" in opts else None
                if block and not names:
                    kind = guard(self.res, "block", "class", "block", self.judge.judge(Body(s, *block, mode="falls", ref=out.setdefault("methods", {})))).kind
                    out["rows"].append(("add", f"block at line {s.line(i)}", kind, only, self.words(s, opts.get("except")), ""))
                    continue
                cond = next((f"{w}: {s.raw(*opts[w], 40)}" for w in ("if", "unless") if w in opts), "")
                for n in names:
                    out["rows"].append(("skip" if x.startswith("skip") else "add", n, "", only, self.words(s, opts.get("except")), cond))
            elif x in ("private", "protected") and s.first[i] and s.first[i + 1]:
                hidden = True
            elif x == "def" and s.k[i + 1] == "i" and s.m[i] > i:
                out.setdefault("methods", {})[s.t[i + 1]] = (s, i + 2, s.m[i])
                if not hidden:
                    out["actions"][s.t[i + 1]] = (s, i + 2, s.m[i])

    def applied(self, found: dict, action: str) -> list:
        live: dict = {}
        for op, name, kind, only, skip, cond in found["rows"]:
            if only is not None and action not in only or action in skip:
                continue
            if op == "skip":
                if not cond:
                    live.pop(name, None)
                continue
            shown = f"before_action {name}" + (f" ({cond})" if cond else "")
            if kind:
                live[name] = Guard(shown, "class", kind, "body")
                continue
            body = self._body(found.get("methods"), name)
            live[name] = guard(self.res, shown, "class", name, self.judge.judge(body) if body else None)
        return list(live.values())

    def reads(self, s, a: int, b: int, method: str) -> list:
        out: dict = {}
        for i in range(a, min(b, a + 3000)):
            if s.t[i] == "params" and s.k[i] == "i":
                if s.t[i + 1] == "[" and s.k[i + 2] in "sy":
                    out[s.t[i + 2]] = 1
                elif s.t[i + 1] == "." and s.t[i + 2] in ("require", "permit", "fetch", "expect"):
                    j = i + 2
                    while s.t[j] in ("require", "permit", "fetch", "expect") and s.t[j + 1] == "(":
                        if s.t[j] == "permit":
                            out.update({s.t[x]: 1 for x, _ in s.args(j + 1) if s.k[x] == "y"})
                        j = s.end(j + 1) + 2
        where = "query" if method in ("GET", "HEAD", "DELETE") else "body"
        return [{"name": n, "in": where, "type": "string", "required": False} for n in list(out)[:60]]


_DSL = frozenset(n[3:] for n in vars(Rails) if n.startswith("do_"))


def extract(tree, res: Result) -> list:
    rails = Rails(tree, res)
    for s in tree.find("rb", r"\broutes\.draw\b"):
        for i in range(s.n):
            if s.t[i] == "draw" and s.t[i - 1] == "." and s.t[i - 2] == "routes" and s.t[i + 1] in ("do", "{"):
                rails.block(s, i + 2, s.end(i + 1), Ctx())
    return []
