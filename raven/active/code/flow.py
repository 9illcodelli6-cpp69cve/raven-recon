"""Forward data flow through one project: each function is read once with its parameters as unknowns, and callers put their
values in place of them. Statements run in order, branches are joined, a plain assignment replaces what was there.

The engine never runs code of the project. What it does not model is listed in the tool's notes: data that goes through a
database or a file and comes back, reflection, by-reference parameters, template files.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, replace

from ...analyzers.base import clip
from . import ir, sources
from .calls import Calls, spell
from .catalog import CLASSES, LOCATION, SET_SINKS, SQL_TEXT
from .checks import Checks
from .project import Project
from .values import NO, NONE, Origin, State, Step, Sym, Taint, Val, cleaned, concat, dedupe, deep, join, merge, part

MAX_STEPS = 60_000                  # expressions evaluated in one function, callbacks included
MAX_CHAIN = 150                     # calls inside calls that are followed
MAX_WAY = 40                        # places listed on one way
MAX_INLINE = 6                      # callbacks inside callbacks
MAX_HITS = 120                      # open paths kept per function
MAX_RESULTS = 20_000
_GUARD = re.compile(r"auth|login|logged|permission|capabilit|current_user|nonce|csrf|xsrf|admin|role|valid|verify|check|allow|safe|white|token|secret|sign|owner|is_ajax|protect|can\b|policy", re.I)


KEY = "#key"                        # "a key of it" in the path of a taint


class Budget(Exception):
    """The time for the whole run is over."""


class Long(Exception):
    """One function took too many steps."""


@dataclass
class Hit:
    """Outside data at a dangerous place."""
    cls: str
    what: str                       # the call as written
    file: str
    line: int
    where: str                      # function
    taint: Taint
    checks: tuple = ()
    entry: object = None            # Func in which the data enters, when known
    need: bool = False              # the receiver is not known to be a database: the text has to look like SQL


@dataclass
class Summary:
    ret: Val = NONE
    hits: list = None
    fields: dict = None             # members the function sets on its object
    always: dict = None             # {(parameter, path): classes} that hold when it returns
    truthy: dict = None             # the same when the result is true
    outs: dict = None               # what it leaves in its arguments: {index: (the whole value, Val)}
    stops: bool = False             # it never returns normally
    cut: bool = False


class Frame:
    def __init__(self, unit, func, label=""):
        self.unit, self.func, self.label = unit, func, label
        self.hits, self.exits, self.breaks, self.nexts = [], [], [], []
        self.seen: set = set()          # keys of ``hits``
        self.html = self.quiet = False
        self.steps, self.inline = 0, 0
        self.web = sources.web(unit)
        self.ran: set = set()           # callbacks already read
        self.closures: list = []
        self.start: dict = {}           # parameters as they came in
        self.outs: dict = {}
        self.yields: list = []
        self.fields: dict = None        # members set on the object, over all ways out


class Engine(Calls, Checks):
    def __init__(self, project: Project, deadline: float = 0.0):
        self.project, self.deadline = project, deadline
        self.sums: dict = {}
        self.active: list = []
        self.results: dict = {}
        self.stopped: dict = {}                      # (sink class, file, line) -> cleaner, for paths that end at a fitting one
        self.cut: list = []                          # functions that were not read to the end
        self.errors: list = []                       # functions on which the engine itself failed
        self.deep_cut = 0
        self.by_field: dict = {}                     # class -> {field: Val} with the outside data that methods store
        self.fr: Frame = None
        self.lang = ""
        self.steps = 0
        self._syms: dict = {}
        self._origins: dict = {}
        self._globals: dict = {}
        self._static: dict = {}
        self._rows: dict = {}
        self.pages: dict = {}                        # PHP global -> outside data that some page puts into it
        self._static_on: set = set()
        self.wordpress = any(re.search(r"\badd_action\s*\(|\$wpdb\b|\bABSPATH\b", t) for n, t in project.texts.items() if project.lang(n) == "php")
        self._ev = {getattr(ir, n[3:]): getattr(self, n) for n in dir(self) if n.startswith("ev_") and hasattr(ir, n[3:])}
        self._do = {getattr(ir, n[3:]): getattr(self, n) for n in dir(self) if n.startswith("do_") and hasattr(ir, n[3:])}

    # ── whole project ────────────────────────────────────────────────────────

    def run(self) -> None:
        names = [n for n in sorted(self.project.texts) if sources.seeded(self.project.lang(n), self.project.texts[n])]
        self.seeded = len(names)
        done: set = set()
        try:
            for _ in range(4):
                for n, name in enumerate(names):
                    if self.deadline and time.monotonic() > self.deadline:
                        self.out_of_time = len(names) - n
                        raise Budget
                    done.add(name)
                    unit = self.project.unit(name)
                    if unit is not None:
                        self.out_of_time = len(names) - n
                        self.file(unit)
                self.out_of_time = 0
                names = self.callers(done)
                if not names:
                    break
                self.seeded += len(names)
            self.fields()
        except Budget:
            self.out_of_time = self.out_of_time or 1

    def callers(self, done: set) -> list:
        """Files without outside data of their own that use a function which returns some."""
        words: dict = {}
        for (file, _, name, *_), s in self.sums.items():
            if name and len(name) > 2 and any(not isinstance(t.origin, Sym) for t in deep(s.ret)):
                words.setdefault(self.project.lang(file), set()).add(name)
        out = []
        for lang, names in words.items():
            rx = re.compile(r"(?<![\w$])(?:" + "|".join(map(re.escape, sorted(names)[:2000])) + r")\s*\(")
            out += [n for n in sorted(self.project.texts) if n not in done and self.project.lang(n) == lang and rx.search(self.project.texts[n])]
        return out

    out_of_time = 0
    seeded = 0

    def file(self, unit) -> None:
        main = ir.Func("", [], unit.body, 1, len(unit.lines), unit.file)
        self.summary(main, unit)
        if unit.lang == "php" and self.page_state is not None:
            for name, v in self.page_state.env.items():
                rows = tuple(t.but(cert=max(1, t.cert)) for t in v.taints if name[:1] == "$")
                if rows:
                    self.pages[name] = Val(dedupe((*rows, *self.pages.get(name, NONE).taints)))
        self.page_state = None
        for f in list(unit.funcs):
            if f.cls is not None or any(x is f for x in unit.top.values()) or f.name and not f.parent:
                self.summary(f, unit)

    def fields(self) -> None:
        """Data that one method stores in the object and another one of the same class uses."""
        for c, facts in list(self.by_field.items()):
            given = {-1: Val((), facts, c)}
            for k in self.project.bases(c) + self.project.heirs(c):
                for f in k.funcs.values():
                    s = self.summary(f)
                    for h in s.hits or () if s else ():
                        if h.need or not (isinstance(h.taint.origin, Sym) and h.taint.origin.index == -1 and h.taint.path):
                            continue
                        self.fr = Frame(self.project.unit(f.file), f)
                        self.lang = self.fr.unit.lang
                        for t in self.bound(h.taint, given, f.line):
                            if t.origin.func is f or isinstance(t.origin, Sym):
                                continue
                            got = self.compose(t, h.taint, f.file, f.line, f"read by {f.qual}")
                            self.hit(h, got.but(cert=max(1, got.cert)), ())

    # ── functions ────────────────────────────────────────────────────────────

    def sym(self, i) -> Sym:
        return self._syms.setdefault(i, Sym(i))

    def origin(self, label, kind, line) -> Origin:
        f = self.fr.unit.file
        key = (f, line, label)
        if key not in self._origins:
            self._origins[key] = Origin(label, kind, f, line, self.fr.func)
        return self._origins[key]

    def source(self, label, kind, line, clean=()) -> Val:
        """A value that comes from outside."""
        if not kind:
            return NONE
        clean, marks = frozenset(clean), frozenset()
        if kind in ("header", "cookie"):
            clean |= {"xss", "redirect"}                       # nobody can set these in another person's browser
        elif kind == "rpc":
            clean |= {"xss", "redirect", "ssrf", "upload"}
        elif kind == "author":
            clean |= {"redirect", "ssrf"}
        elif kind == "own url":
            marks = frozenset(("own",))
        if self.wordpress and label.startswith("$_") and kind != "file":
            marks |= {"slashed"}
        return Val((Taint(self.origin(label, kind, line), (), None, clean, marks),))

    def summary(self, func: ir.Func, unit=None):
        """Effects of a function, or None while it is being read (recursion) or when calls are nested too deeply."""
        key = (func.file, func.line, func.name, id(func.cls) if func.cls is not None and func.cls.name.startswith("class@") else func.cls.name if func.cls else "", func.end)
        if key in self.sums:
            return self.sums[key]
        if key in self.active or len(self.active) >= MAX_CHAIN:
            self.deep_cut += key not in self.active
            return None
        unit = unit or self.project.unit(func.file)
        if unit is None:
            return None
        keep = self.fr, self.lang
        self.active.append(key)
        fr = self.fr = Frame(unit, func)
        self.lang = unit.lang
        out = Summary(hits=fr.hits)
        st = State()
        if unit.lang == "php" and not func.name and func.cls is None and len(self.active) == 1:
            self.page_state = st
        try:
            self.enter(func, st)
            end = self.block(func.body, st)
            self.leave(end, None)
            self.loose(st)
        except (Long, RecursionError):
            out.cut = True
            self.cut.append(f"{func.file}:{func.line} {func.qual}")
        except (TypeError, ValueError, LookupError, AttributeError) as exc:      # one odd function must not end the run
            out.cut = True
            self.errors.append(f"{func.file}:{func.line} {func.qual}: {type(exc).__name__}: {exc}"[:300])
        finally:
            self.active.pop()
            self.fr, self.lang = keep
        live = fr.exits
        if live:
            out.ret = _result(fr)
            out.always = _common(valid for _, _, valid in live)
            out.truthy = _common(yes for _, yes, _ in live if yes is not None)
            out.fields, out.outs = fr.fields, fr.outs
        out.stops = not live and not out.cut and bool(func.body)
        self.sums[key] = out
        return out

    def leave(self, st: State, value, node=None) -> None:
        """One normal way out of the function with its result."""
        if st.dead:
            return
        fr = self.fr
        v = value if value is not None else NONE
        fixed = {k: c for k, c in st.valid.items() if isinstance(k[0], Sym)}
        yes = None
        if value is not None and v.lit not in (False, None, 0, ""):
            yes = fixed
            if node is not None and v.lit is NO and not v.taints:
                also = st.copy()
                self.assume(node, True, also)
                yes = {k: c for k, c in also.valid.items() if isinstance(k[0], Sym)}
        fr.exits.append((v.but(cond=None) if v.cond is not None else v, yes, fixed))
        if fr.inline == 0 and fr.func and fr.func.name:
            for i, p in enumerate(_params(fr.func, self.lang)):
                now = st.env.get(p.name) if isinstance(p.name, str) else None
                whole = "ref" in p.marks
                if now is not None and (whole or now.fields) and now is not fr.start.get(p.name):
                    had = fr.outs.get(i)
                    fr.outs[i] = (whole, merge(had[1], now) if had else now)
        me = fr.func and self.me(fr.func)
        if me and fr.inline == 0:
            own = st.env.get(me)
            if own is not None and own.fields:
                had = fr.fields
                fr.fields = own.fields if had is None else {k: merge(had[k], v) if k in had else v for k, v in {**had, **own.fields}.items()}
                facts = None
                for name, f in own.fields.items():
                    real = _real(f)
                    if real is not None:
                        facts = self.by_field.setdefault(fr.func.cls, {}) if facts is None else facts
                        facts[name] = merge(facts[name], real) if name in facts else real

    def me(self, func) -> str:
        """Name of the object itself inside a method."""
        if func.cls is None or func.static:
            return ""
        if self.lang == "py":
            return func.params[0].name if func.params and func.params[0].type in ("self", "cls") else ""
        return "$this" if self.lang == "php" else "this"

    def enter(self, func, st) -> None:
        """Parameters as unknowns, and as outside data where the framework fills them."""
        fr = self.fr
        rows, fr.html = sources.ENTRY[self.lang](fr.unit, func, self.project)
        me = self.me(func)
        if me:
            st.env[me] = Val((Taint(self.sym(-1)),), None, func.cls) if not (self.lang == "py" and func.params[0].type == "cls") else Val(ref=("class", func.cls))
        i = 0
        for p in func.params:
            if p.type in ("self", "cls") and self.lang == "py":
                continue
            self.param(p, Val((Taint(self.sym(i)),)), rows, st, func.line)
            i += 1
        if me:                                                 # promoted constructor parameters are fields at once
            own = {p.name.lstrip("$"): st.env[p.name] for p in func.params if "property" in p.marks and isinstance(p.name, str)}
            if own:
                st.env[me] = st.env[me].but(fields=own)
        for m in func.marks:
            text = fr.unit.text(m.line)
            if _GUARD.search(text) or "auth=" in text:
                st.checks += ((fr.unit.file, m.line, clip(text, 160)),)
        for name, route in self.route_params(func).items():
            p = next((p for p in func.params if isinstance(p.name, str) and p.name.lstrip("$") == name), None)
            if p is not None and p.name not in rows and not sources.clean_type(p.type):
                st.env[p.name] = NONE if route in ("integer", "number", "uuid", "boolean", "date") else \
                    merge(st.env[p.name], self.source(f"path parameter {name}", "input", func.line, () if route == "path" else ("path",)))
        fr.start = {p.name: st.env.get(p.name) for p in func.params if isinstance(p.name, str)}

    routes: dict = {}                   # function name -> [(handler name parts, file, {path parameter: type})], set by the caller

    def route_params(self, func) -> dict:
        """Path parameters that a route file elsewhere gives to this handler (Django, Laravel)."""
        if self.lang == "js":
            return {}
        for names, file, params in self.routes.get(func.name, ()):
            owner = names[-2] if len(names) > 1 else ""
            if func.cls.name == owner if func.cls is not None else owner[:1].lower() == owner[:1] or file == func.file:
                return params
        return {}

    def param(self, p, val: Val, rows: dict, st: State, line: int) -> None:
        """Bind one parameter: ``val`` is what the caller gives."""
        key, lang = sources.param_key(p), self.lang
        t = p.type
        row = rows.get(key)
        if row is not None:
            label, kind, clean = row
            if clean == "all":
                val = NONE
            elif kind == "next":
                val = merge(val, Val((), {k: self.source(k, "input", line) for k in ("params", "searchParams")} | {"url": self.source("url", "input", line).but(typ="url")}))
            else:
                v = self.source(label, "input" if kind == "upload" else kind, line, ("path",) if clean == "path" else ())
                if kind == "upload":
                    v = Val((), None, "file", None).but(taints=()) if lang != "py" else Val((), {"filename": v, "file": v, "content_type": NONE})
                elif clean == "model":
                    c = self.project.klass(self.fr.unit.file, t)
                    v = v.but(typ=c) if c is not None else v if t in ("", "dict", "Any") else NONE
                val = merge(val, v)
        elif isinstance(p.name, str) and not p.rest and sources.is_request(lang, p.name, t) and (self.fr.web or t):
            val = val.but(typ="request")
        elif lang == "js" and isinstance(p.name, str) and sources.is_context(p.name, t):
            val = val.but(typ="ctx")
        elif t and lang == "php" and sources.clean_type(t):
            val = NONE
        elif t and t not in ("self", "cls"):
            c = self.project.klass(self.fr.unit.file, t)
            full = self.fr.unit.uses.get(t, (t,))[0] if lang == "php" else t
            val = val.but(typ=c) if c is not None else val.but(typ=full) if val.typ is None and t[:1].isupper() else val
        if p.default is not None and isinstance(p.default, ir.Const) and isinstance(p.default.value, str) and val.text is None and not val.taints:
            val = val.but(text=p.default.value)
        if isinstance(p.name, str):
            st.env[p.name] = val
        else:
            self.assign(p.name, val, st, line)
            if lang == "js":
                for name in _bound(p.name) & sources.REQUEST_NAMES["js"]:       # ({ request, params }) => ...
                    st.env[name] = st.env.get(name, NONE).but(typ="request")

    def loose(self, st: State) -> None:
        """Callbacks that were stored or returned and never called: read them with what is known at the end."""
        for func, env in self.fr.closures:
            if id(func) not in self.fr.ran:
                self.inline(func, State(dict(env.env), env.checks, dict(env.valid)), [], func.line)

    # ── statements ───────────────────────────────────────────────────────────

    def block(self, rows, st: State) -> State:
        if self.lang == "js" and self.fr.func is not None:
            for s in rows:                                     # function declarations hold before their line
                if type(s) is ir.Def and isinstance(s.what, ir.Func):
                    self.do_Def(s, st)
        for s in rows:
            if st.dead:
                break
            fn = self._do.get(type(s))
            if fn is not None:
                fn(s, st)
        return st

    def do_Do(self, s, st):
        v = self.ev(s.value, st)
        x = s.value
        if self.lang == "py" and isinstance(x, ir.Call) and x.args and isinstance(x.func, (ir.Name, ir.Attr)) and spell(x.func) in ("int", "float", "uuid.UUID", "UUID", "ipaddress.ip_address", "Decimal"):
            self.clean_node(x.args[0], self.every, st)          # it raises on anything else
        return v

    def do_Ret(self, s, st):
        v = self.ev(s.value, st) if s.value is not None else None
        if st.dead:
            return
        fr = self.fr
        if fr.html and v is not None and fr.inline == 0:
            self.page(s.value, v, st, s.line)
        self.leave(st, v, s.value)
        st.dead = True

    def page(self, node, v, st, line) -> None:
        """A route handler's result that the framework sends as HTML."""
        if isinstance(node, ir.Seq) and node.items and v.fields:
            node, v = node.items[0], v.fields.get("0", NONE)
        if isinstance(node, (ir.Map, ir.Seq)) or "#type" in st.env:
            return
        rows = [t for t in v.taints if t.origin.kind != "input" or self.lang != "py" or "cat" in t.marks or t.pure or "str" in t.marks]
        self.emit("xss", "returned page", line, rows, st)

    def do_Raise(self, s, st):
        if s.value is not None:
            self.ev(s.value, st)
        st.dead = True

    def do_Echo(self, s, st):
        for x in s.values:
            v = self.ev(x, st)
            if "#type" not in st.env and not st.dead:
                self.emit("xss", "echo", x.line, v.taints, st)

    def do_If(self, s, st):
        self.ev(s.test, st)
        if st.dead:
            return
        yes, no = st.copy(), st
        no = State(dict(st.env), st.checks, dict(st.valid))
        self.assume(s.test, True, yes)
        self.assume(s.test, False, no)
        before, line = st.checks, self.check_row(s.test)
        if line:
            yes.checks += (line,) if len(before) < 40 else ()
        self.block(s.body, yes)
        self.block(s.orelse, no)
        if line and yes.dead != no.dead and len(before) < 40:    # only one side goes on: the condition holds from here
            kept = no if yes.dead else yes
            kept.checks = before + (line,) + tuple(c for c in kept.checks[len(before):] if c != line)
        elif not yes.dead and not no.dead:
            yes.checks = no.checks = before
        st.take(join(yes, no))

    def check_row(self, test):
        """The condition as written, when it reads like a check."""
        key = (self.fr.unit.file, test.line)
        if key not in self._rows:
            text = self.fr.unit.text(test.line)
            self._rows[key] = (*key, clip(text, 160)) if text and _GUARD.search(text) else None
        return self._rows[key]

    def do_Loop(self, s, st):
        it = self.ev(s.iter, st) if s.iter is not None else None
        fr = self.fr
        breaks, nexts = fr.breaks, fr.nexts
        fr.breaks, fr.nexts = [], []
        out = None
        for turn in range(2):
            one = st.copy()
            if s.test is not None:
                self.ev(s.test, one)
                if not one.dead:
                    self.assume(s.test, True, one)
            if s.target is not None:
                if s.keys:
                    v = self.element(it, True)
                elif s.key is not None or self.lang != "py":
                    v = self.element(it)
                else:
                    v = self.element(it, _is_mapping(s.iter, it))
                self.assign(s.target, self.at(v, s.line), one, s.line)
                if s.key is not None:
                    self.assign(s.key, self.element(it, True), one, s.line)
            self.block(s.body, one)
            for other in fr.nexts:
                one = join(one, other)
            fr.nexts = []
            if not one.dead:
                self.block(s.step, one)
            changed = not one.dead and any(v is not (old := st.env.get(k)) and old is not None and (v.taints or v.fields) and _keys(v) != _keys(old) for k, v in one.env.items())
            after = join(st.copy(), one)
            out = after if out is None else join(out, after)
            if not changed or turn:
                break
            st.take(after)
        if s.test is not None and not out.dead:
            self.assume(s.test, False, out)
        self.block(s.orelse, out)
        for other in fr.breaks:
            out = join(out, other)
        fr.breaks, fr.nexts = breaks, nexts
        st.take(out)

    def do_Jump(self, s, st):
        (self.fr.breaks if s.kind == "break" else self.fr.nexts).append(st.copy())
        st.dead = True

    def do_Try(self, s, st):
        before = st.copy()
        self.block(s.body, st)
        out = st.copy()
        for name, body in s.handlers:
            one = before.copy()
            one.env = {**st.env, **{k: merge(v, st.env[k]) if k in st.env and st.env[k] is not v else v for k, v in before.env.items()}}
            if name:
                one.env[name] = NONE
            self.block(body, one)
            out = join(out, one)
        if s.final:
            dead = out.dead
            out.dead = False
            self.block(s.final, out)
            out.dead = out.dead or dead
        st.take(out)

    def do_Switch(self, s, st):
        self.ev(s.subject, st)
        fr = self.fr
        breaks, fr.breaks = fr.breaks, []
        out, last, default = None, None, False
        for tests, body in s.cases:
            one = st.copy()
            if tests:
                if all(isinstance(t, (ir.Const, ir.Attr)) for t in tests):
                    if isinstance(s.subject, ir.Const):        # switch (true) { case cond: }
                        pass
                    else:
                        self.clean_node(s.subject, self.every, one)
                elif isinstance(s.subject, ir.Const):
                    self.assume(tests[0], True, one)
            else:
                default = True
            if last is not None and not last.dead:
                one = join(one, last)
            self.block(body, one)
            last = one
            if not s.falls:
                out = one if out is None else join(out, one)
                last = None
        if last is not None:
            out = last if out is None else join(out, last)
        for other in fr.breaks:
            out = other if out is None else join(out, other)
        fr.breaks = breaks
        if out is None or not default:
            out = st.copy() if out is None else join(st.copy(), out)
        st.take(out)

    def do_Def(self, s, st):
        if isinstance(s.what, ir.Func) and self.fr.func is not None and not any(x is s.what for x in self.fr.unit.top.values()):
            self.closure(s.what, st)
            st.env[s.what.name] = Val(ref=("closure", s.what, st))

    def do_Use(self, s, st):
        if self.lang == "php":
            for name, _, _ in s.rows:
                st.env.pop(name, None)
                v = self.shared(name)
                if v is not NONE:
                    st.env[name] = v
            return
        if self.active and self.fr.func is not None and self.fr.func.name:
            for local, module, name in s.rows:
                got = self.project.imported(self.fr.unit.file, module, name)
                if got is not None and local != "*":
                    st.env[local] = self.known(got)

    def shared(self, name: str) -> Val:
        """A PHP global as the page that runs left it, or as another page of the project fills it."""
        if self.page_state is not None and name in self.page_state.env:
            v = self.page_state.env[name]
            return v if not any(isinstance(t.origin, Sym) for t in v.taints) else NONE
        return self.pages.get(name, NONE)

    page_state: State = None            # state of the PHP page that is being read

    # ── expressions ──────────────────────────────────────────────────────────

    def ev(self, x, st: State) -> Val:
        fr = self.fr
        fr.steps += 1
        self.steps += 1
        if self.steps & 1023 == 0 and self.deadline and time.monotonic() > self.deadline:
            raise Budget
        if fr.steps > MAX_STEPS:
            raise Long
        fn = self._ev.get(type(x))
        return fn(x, st) if fn is not None else NONE

    def ev_Const(self, x, st):
        v = x.value
        if isinstance(v, str):
            return Val(text=v, lit=v)
        return Val(text=str(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None, lit=v)

    def ev_Regex(self, x, st):
        return Val(typ="regex", text=x.value)

    def ev_Name(self, x, st):
        v = st.env.get(x.id)
        if v is not None:
            return v
        if self.lang == "php":
            if x.id[:1] == "$":
                kind = sources.SUPER.get(x.id)
                if x.id == "$GLOBALS":
                    return Val(typ="$globals")
                if kind is None:
                    return st.env.get("#any", NONE)            # after extract($_POST) or $$name = ...
                if kind in ("file", "server"):
                    return Val(typ="$" + kind)
                return self.source(x.id, kind, x.line)
            if x.id in ("self", "static", "parent"):
                cls = self.fr.func.cls if self.fr.func else None
                if cls is not None and x.id == "parent":
                    cls = next(iter(self.project.bases(cls)[1:]), None)
                return Val(ref=("class", cls)) if cls is not None else NONE
        return self.name(x.id, x.line)

    def name(self, name, line) -> Val:
        """A name that is not local: of the module, imported or built in."""
        key = (self.fr.unit.file, name)
        if key not in self._globals:
            self._globals[key] = NONE                          # while it is looked up
            got = self.project.symbol(self.fr.unit.file, name)
            self._globals[key] = self.known(got) if got is not None else Val(ref=("free", name))
        return self._globals[key]

    def known(self, got) -> Val:
        """Value of what :meth:`Project.symbol` found."""
        if got is None:
            return NONE
        if isinstance(got, ir.Func):
            return Val(ref=("func", got))
        if isinstance(got, ir.Class):
            return Val(ref=("class", got))
        if got[0] == "static":
            return self.static(got[1], got[2])
        if got[0] == "lib":
            return Val(ref=got, typ="request" if got[1].endswith(".request") and not got[1].startswith(("urllib", "django.test")) else None)
        return Val(ref=got)

    def static(self, file, node) -> Val:
        """Value of a module-level expression, without reporting anything."""
        key = (file, node.line, id(node))
        if key in self._static:
            return self._static[key]
        if key in self._static_on or len(self._static_on) > 20:
            return NONE
        unit = self.project.unit(file)
        if unit is None:
            return NONE
        keep = self.fr, self.lang
        self.fr, self.lang = Frame(unit, None), unit.lang
        self.fr.quiet = True
        self._static_on.add(key)
        try:
            v = self.ev(node, State())
        except Long:
            v = NONE
        finally:
            self._static_on.discard(key)
            self.fr, self.lang = keep
        v = Val((), v.fields, v.typ, v.ref, v.text if not v.taints else None, v.lit)
        self._static[key] = v
        return v

    def ev_Attr(self, x, st):
        if self.lang == "js":
            text = spell(x)
            kind = sources.BROWSER.get(re.sub(r"^(?:(?:window|document|self|top|parent|globalThis)\.)+(?=location\b)|^(?:window|globalThis)\.(?=document\b)", "", text))
            if kind and text.partition(".")[0] not in st.env:
                return self.applied(self.source(text, kind, x.line), st)
            if text == "process.env" or text.startswith("import.meta"):
                return NONE
        obj = self.ev(x.obj, st)
        return self.applied(self.member(obj, x.name, x.line, x, st), st)

    def ev_Index(self, x, st):
        obj = self.ev(x.obj, st)
        if x.key is None:
            return NONE
        key = self.ev(x.key, st)
        if isinstance(x.key, ir.Star):
            return obj.but(fields=None, lit=NO, text=None, taints=dedupe(deep(obj))) if obj.taints or obj.fields else NONE
        name = key.const
        if name is not None:
            return self.applied(self.member(obj, name, x.line, x, st, True), st)
        if not obj.fields and not obj.taints:
            if obj.typ in ("$file", "file[]", "request"):
                return self.member(obj, "*", x.line, x, st, True)
            return NONE
        return self.applied(self.element(obj), st)

    def applied(self, v: Val, st: State) -> Val:
        """Checks that were made on the same part of the same origin hold here as well."""
        valid = st.valid if st is not None else None
        if not valid or not v.taints:
            return v
        out = []
        for t in v.taints:
            if t.pure:
                extra = frozenset()
                for n in range(len(t.path) + 1):
                    extra |= valid.get((t.origin.id, t.path[:n]), frozenset())
                if t.origin.kind == "input" and t.path:
                    extra |= valid.get(("request", t.path[-1:]), frozenset())
                if not extra <= t.clean:
                    t = t.but(clean=t.clean | extra)
            elif t.sub:
                extra = frozenset().union(*(valid.get((t.trail or t.origin, t.path, t.sub[:n]), ()) for n in range(1, len(t.sub) + 1)))
                if not extra <= t.clean:
                    t = t.but(clean=t.clean | extra)
            out.append(t)
        return v.but(taints=tuple(out))

    def derive(self, obj: Val, name: str) -> tuple:
        return part(obj.taints, name)

    _NUMBERS = frozenset(("length", "byteLength"))

    def member(self, obj: Val, name: str, line: int, node=None, st=None, key: bool = False) -> Val:
        """``obj.name`` or ``obj[name]``."""
        if obj is NONE:
            return NONE
        if name == KEY:                                        # a key of the object: fixed names unless the whole is input
            return Val(tuple(t.but(path=t.path + (KEY,)) if isinstance(t.origin, Sym) and t.pure else t.but(pure=False) for t in obj.taints))
        typ, lang = obj.typ, self.lang
        if obj.fields and name in obj.fields:
            return obj.fields[name]
        if isinstance(typ, str):
            got = self.library_member(obj, typ, name, line, node, key)
            if got is not None:
                return got
        ref = obj.ref
        if ref is not None and not obj.taints:
            return self.ref_member(obj, ref, name)
        if name in self._NUMBERS and not key:
            return NONE
        if isinstance(typ, ir.Class):
            if lang == "py" and not key and name in ("path", "headers", "rfile") and any(b.endswith("HTTPRequestHandler") for c in self.project.bases(typ) for b in c.bases):
                return self.source(f"self.{name}", "header" if name == "headers" else "input", line)
            if name in ("request", "req") and not key and lang != "js" and self.fr.web and self.project.field_type(typ, name) == ("", "") and self.project.method(typ, name) is None:
                return Val(self.derive(obj, name), None, "request")
            m = self.project.method(typ, name) if not key else None
            if m is not None:
                if any(isinstance(d, ir.Name) and d.id in ("property", "cached_property", "get") for d in m.marks):
                    return self.call(m, [], {}, obj, line)
                rows = self.project.bodies(typ, name) if not m.body else ()
                return Val(ref=("bound", rows[0] if len(rows) == 1 else m, obj) if len(rows) < 2 else ("many", rows, obj))
            if "cleaned_data" == name and obj.taints:
                return self.form(typ, obj)
            type_, file = self.project.field_type(typ, name)
            if type_:
                if sources.clean_type(type_) and lang != "js":
                    return NONE
                c = self.project.klass(file, type_)
                if c is None and lang == "php" and (unit := self.project.unit(file)) is not None:
                    type_ = unit.uses.get(type_, (type_,))[0]
                return Val(self.derive(obj, name), None, c if c is not None else type_)
            value, file = self.project.field_value(typ, name)
            if value is not None:
                v = self.static(file, value)
                return Val(self.derive(obj, name), v.fields, v.typ, v.ref, v.text)
        if not obj.taints:
            if obj.fields:
                return obj.fields.get("*", NONE)
            return NONE
        return Val(self.derive(obj, name))

    def form(self, c, obj) -> Val:
        """Django ``form.cleaned_data``: typed fields are converted."""
        fields = {}
        for k in self.project.bases(c):
            for name, x in k.values.items():
                kind = spell(x.func) if isinstance(x, ir.Call) else ""
                if re.search(r"(?:Integer|Float|Decimal|Boolean|Date|Time|DateTime|Choice|UUID|Duration|Slug|IPAddress)Field$", kind):
                    fields[name] = NONE
        return Val(tuple(t.but(pure=False) for t in obj.taints), fields)

    def ref_member(self, obj, ref, name) -> Val:
        kind = ref[0]
        if kind in ("lib", "free"):
            if name == "promises":                             # fs.promises has the names of fs
                return obj
            full = f"{ref[1]}.{name}"
            return Val(ref=(kind, full), typ="request" if name == "request" and self.lang == "py" and ref[1].partition(".")[0] in ("flask", "odoo", "bottle") else None)
        if kind == "mod":
            lang = self.project.lang(ref[1])
            got = self.project.symbol(ref[1], name) if lang == "py" else self.project.exported(ref[1], name) or self.project.exported(ref[1], "default") if name == "default" else self.project.exported(ref[1], name)
            if got is None and lang == "py":
                sub = self.project.module(ref[1], "." + name) if ref[1].endswith("__init__.py") else ""
                got = ("mod", sub) if sub else None
            return self.known(got)
        if kind == "class" and ref[1] is not None:
            m = self.project.method(ref[1], name)
            if m is not None:
                return Val(ref=("func", m))
            value, file = self.project.field_value(ref[1], name)
            if value is not None:
                return self.static(file, value)
            return Val(ref=("free", f"{ref[1].name}.{name}"))
        return NONE

    def element(self, v: Val, keys: bool = False) -> Val:
        """One item of a collection (or one key)."""
        if v is None or v is NONE:
            return NONE
        if keys:
            return self.member(v, KEY, 0)
        if v.typ in ("$file",):
            return Val(typ="file")
        out = Val(self.derive(v, "*") if v.taints else ())
        for f in (v.fields or {}).values():
            if f.taints or f.fields or f.ref or f.typ:
                out = merge(out, f)
        return out if out.taints or out.fields or out.ref or out.typ else NONE

    def ev_Cat(self, x, st):
        vals = []
        for p in x.parts:
            v = self.ev(p, st)
            if v.cond is not None:
                v = v.but(cond=None)
            vals.append(v)
        if len(vals) == 2 and not any(v.text is not None or v.taints for v in vals) and any(v.fields for v in vals):
            return merge(*vals)                                # lists
        return concat(vals)

    def ev_Op(self, x, st):
        for a in x.args:
            self.ev(a, st)
        return NONE if x.op not in ("==", "!=", "in", "not in", "not", "has", "isset", "empty") else Val(cond=x)

    def ev_Logic(self, x, st):
        left = self.ev(x.left, st)
        if st.dead:
            return NONE
        if self.fr.quiet:
            return merge(left, self.ev(x.right, st)) if x.op != "and" else self.ev(x.right, st)
        other = st.copy()
        if x.op != "??":
            self.assume(x.left, x.op == "and", other)
        right = self.ev(x.right, other)
        if other.dead:                                         # "check(x) or die()"
            self.assume(x.left, x.op != "and", st)
            row = self.check_row(x.left)
            st.checks += (row,) if row else ()
            return left
        st.take(join(st.copy(), other))
        if x.op == "and":
            return right.but(cond=x)
        if left.lit is not NO and not left.lit:
            return right
        v = merge(left, right)
        return v.but(cond=x) if v is not NONE else Val(cond=x)

    def ev_Cond(self, x, st):
        test = self.ev(x.test, st)
        if self.fr.quiet:
            return merge(test if x.a is None else self.ev(x.a, st), self.ev(x.b, st))
        yes, no = st.copy(), st.copy()
        self.assume(x.test, True, yes)
        self.assume(x.test, False, no)
        a = test if x.a is None else self.ev(x.a, yes)
        b = self.ev(x.b, no)
        st.take(join(yes, no))
        if yes.dead:
            return b
        return a if no.dead else merge(a, b)

    def ev_Seq(self, x, st):
        fields = {}
        star = []
        for i, item in enumerate(x.items):
            v = self.ev(item.value if isinstance(item, ir.Star) else item, st)
            if isinstance(item, ir.Star):
                star.append(self.element(v))
            elif i < 60:
                fields[str(i)] = v
            elif v.taints:
                star.append(v)
        for v in star:
            fields["*"] = merge(fields["*"], v) if "*" in fields else v
        return Val((), fields)

    def ev_Map(self, x, st):
        fields, taints = {}, ()
        for key, value in x.pairs:
            v = self.ev(value, st)
            if key is None:
                taints += v.taints
                if v.taints:
                    fields = {k: merge(f, Val(part(v.taints, k))) for k, f in fields.items()}
                for k, f in (v.fields or {}).items():
                    fields[k] = f
                continue
            k = self.ev(key, st)
            name = key.id if isinstance(key, ir.Name) and self.lang == "php" and key.id[:1] != "$" else k.const
            if name is None:
                name = "*"
                if k.taints:
                    taints += tuple(t.but(pure=False) for t in k.taints)
                v = merge(fields[name], v) if name in fields else v
            if len(fields) < 200:
                fields[name] = v
        return Val(taints, fields)

    def ev_Star(self, x, st):
        return self.ev(x.value, st)

    def ev_Yield(self, x, st):
        v = self.ev(x.value, st)
        self.fr.yields.append(self.element(v) if isinstance(x.value, ir.Star) else v)
        return NONE

    def ev_Many(self, x, st):
        v = NONE
        for i in x.items:
            v = self.ev(i, st)
        return v

    def ev_Cast(self, x, st):
        v = self.ev(x.value, st)
        if x.type == "int":
            return NONE
        return v.but(taints=dedupe(t.but(pure=False, clean=t.clean | {"nosql"}) for t in deep(v)), fields=None) if x.type == "string" else v

    def ev_Comp(self, x, st):
        one = st.copy()
        for target, it, conds in x.rounds:
            v = self.ev(it, one)
            self.assign(target, self.element(v, _is_mapping(it, v)), one, x.line)
            for c in conds:
                self.ev(c, one)
                self.assume(c, True, one)
        v = self.ev(x.value, one)
        return Val((), {"*": v}) if v.taints or v.fields or v.typ or v.ref else NONE

    def ev_Fn(self, x, st):
        self.closure(x.func, st)
        if self.fr.func is None:                               # a value of a module: it runs in its own file
            return Val(ref=("func", x.func))
        return Val(ref=("closure", x.func, st))

    def closure(self, func, st):
        if not self.fr.quiet and len(self.fr.closures) < 400 and not any(f is func for f, _ in self.fr.closures[-40:]):
            self.fr.closures.append((func, st))

    def ev_Exit(self, x, st):
        v = self.ev(x.value, st) if x.value is not None else NONE
        if x.out and "#type" not in st.env:
            self.emit("xss", "exit", x.line, v.taints, st)
        st.dead = True
        return NONE

    def ev_Include(self, x, st):
        v = self.ev(x.value, st)
        self.emit("include", "include", x.line, v.taints, st)
        return NONE

    def ev_Jsx(self, x, st):
        fields = {}
        for name, a in x.attrs:
            v = self.ev(a, st)
            if name == "dangerouslySetInnerHTML":
                html = v.fields.get("__html", NONE) if v.fields else v
                self.emit("xss", "dangerouslySetInnerHTML", a.line, html.taints, st)
            elif name == "srcDoc":
                self.emit("xss", "srcDoc", a.line, v.taints, st)
            elif name == "":
                fields.update(v.fields or {})
            else:
                fields[name] = v
        for c in x.children:
            self.ev(c, st)
        if x.tag[:1].isupper() and "." not in x.tag and any(f.taints or f.fields for f in fields.values()):
            ref = st.env.get(x.tag, None) or self.name(x.tag, x.line)
            if ref.ref and ref.ref[0] == "func":
                self.call(ref.ref[1], [Val((), fields)], {}, None, x.line)
        return NONE

    def ev_Set(self, x, st):
        if x.op in (".", "|", "-"):
            old = self.ev(x.target, st)
            new = self.ev(x.value, st)
            v = NONE if x.op == "-" else merge(old, new) if x.op == "|" else merge(old, new) if old.fields and not old.text else concat([old, new])
        else:
            v = self.ev(x.value, st)
        if st.dead:
            return NONE
        line = x.value.line if isinstance(x.value, (ir.Call, ir.Cat)) and x.value.line > x.line else x.line
        v = self.at(v, line)
        if isinstance(x.value, (ir.Op, ir.Logic, ir.Call)) and not v.fields and v.cond is None:
            v = v.but(cond=x.value)
        if self.lang == "js" and isinstance(x.target, (ir.Attr, ir.Name)):
            self.set_sink(x, v, st)
        self.assign(x.target, v, st, x.line)
        return v

    def set_sink(self, x, v, st) -> None:
        name = x.target.name if isinstance(x.target, ir.Attr) else ""
        if name in SET_SINKS:
            self.emit(SET_SINKS[name], spell(x.target) + " =", x.line, v.taints, st)
        elif (name in ("href", "location") or not name) and LOCATION.match(spell(x.target)) and spell(x.target).partition(".")[0] not in st.env:
            self.emit("redirect", spell(x.target) + " =", x.line, v.taints, st)
        elif name == "body" and spell(x.target) in ("ctx.body", "ctx.response.body", "context.body") and "<" in (v.text or ""):
            self.emit("xss", "ctx.body =", x.line, v.taints, st)
        elif name == "type" and spell(x.target) in ("ctx.type", "ctx.response.type") and "html" not in (v.text or ""):
            st.env["#type"] = v

    def at(self, v: Val, line: int, note: str = "") -> Val:
        """The value with this line added to the way of its outside data."""
        if not v.taints:
            return v
        file = self.fr.unit.file
        return v.but(taints=tuple(t.step(file, line, note) for t in v.taints))

    # ── assignment ───────────────────────────────────────────────────────────

    def assign(self, target, v: Val, st: State, line: int) -> None:
        kind = type(target)
        if kind is ir.Name:
            st.env[target.id] = v
        elif kind is ir.Attr or kind is ir.Index:
            self.put(target, v, st)
        elif kind is ir.Seq:
            for i, t in enumerate(target.items):
                if isinstance(t, ir.Star):
                    self.assign(t.value, Val((), {"*": self.element(v)}), st, line)
                elif not isinstance(t, ir.Const):
                    self.assign(t, self.applied(self.member(v, str(i), line, None, st, True), st), st, line)
        elif kind is ir.Map:
            for key, t in target.pairs:
                if key is None:
                    self.assign(t, v, st, line)
                elif isinstance(key, ir.Const):
                    self.assign(t, self.at(self.applied(self.member(v, str(key.value), line, None, st), st), line), st, line)
                else:
                    self.assign(t, self.element(v), st, line)
        elif kind is ir.Set:
            self.assign(target.target, merge(v, self.ev(target.value, st)), st, line)
        elif kind is ir.Star:
            self.assign(target.value, v, st, line)

    def put(self, node, v: Val, st: State, depth: int = 0) -> None:
        """Store into a member: the object gets a new value with that member replaced."""
        if depth > 5 or not isinstance(node, (ir.Attr, ir.Index)):
            return
        if isinstance(node, ir.Attr):
            key = node.name
        else:
            key = self.ev(node.key, st).const if node.key is not None else None
        if isinstance(node.obj, ir.Name) and node.obj.id == "$GLOBALS":          # $$name = ...
            st.env["#any" if key is None else "$" + key] = Val(tuple(t.but(pure=False) for t in v.taints)) if key is None else v
            return
        base = self.peek(node.obj, st)
        if base is None:
            return
        fields = dict(base.fields or {})
        if key is None:
            fields = {k: merge(f, v) for k, f in fields.items()}
            fields.setdefault("*", v)
        elif len(fields) < 200:
            fields[key] = v
        new = base.but(fields=fields, lit=NO)
        if isinstance(node.obj, ir.Name):
            st.env[node.obj.id] = new
        else:
            self.put(node.obj, new, st, depth + 1)

    def peek(self, node, st):
        """Value of a place that can be written to, or None."""
        if isinstance(node, ir.Name) and self.lang == "php" and node.id in ("self", "static"):
            return self.ev(node, st)
        if isinstance(node, ir.Name):
            return st.env.get(node.id) or (NONE if node.id[:1] == "$" or self.lang != "php" else None)
        if isinstance(node, (ir.Attr, ir.Index)):
            return self.ev(node, st)
        return None

    # ── results ──────────────────────────────────────────────────────────────

    def emit(self, cls, what, line, taints, st: State, need: bool = False) -> None:
        """Outside data at a dangerous place of class ``cls``: a result, or an open path for the callers."""
        fr = self.fr
        if fr.quiet or not taints or st.dead:
            return
        for t in taints:
            if not isinstance(t.origin, Sym) and (need or not _possible(t, cls)):
                continue
            if cleaned(t, cls):
                self.blocked(cls, line, t)
                continue
            where = fr.func.qual if fr.func and (fr.func.name or fr.func.cls) else ""
            t = t.step(fr.unit.file, line)
            self.hit(Hit(cls, clip(what, 80), fr.unit.file, line, where, t, st.checks, None, need), t, ())

    def blocked(self, cls, line, t) -> None:
        if len(self.stopped) < 5000 and not isinstance(t.origin, Sym):
            self.stopped.setdefault((cls, self.fr.unit.file, line), (t.label(), t.trail))

    def known_hit(self, h: Hit, a: Taint) -> bool:
        """An equal open path is there already, so the steps need not be put together again."""
        return isinstance(a.origin, Sym) and (h.cls, h.file, h.line, a.origin, a.path, a.clean | h.taint.clean, h.need) in self.fr.seen

    def hit(self, h: Hit, t: Taint, checks: tuple) -> None:
        """File a hit under its real origin, or keep it open when the data is a parameter."""
        checks = tuple(dict.fromkeys(checks + h.checks))[:12]
        if isinstance(t.origin, Sym):
            fr = self.fr
            if fr is None or len(fr.hits) >= MAX_HITS:
                return
            key = (h.cls, h.file, h.line, t.origin, t.path, t.clean, h.need)
            if key not in fr.seen:
                fr.seen.add(key)
                fr.hits.append(Hit(h.cls, h.what, h.file, h.line, h.where, t, checks, None, h.need))
            return
        if cleaned(t, h.cls) or not _possible(t, h.cls):
            return
        key = (h.cls, h.file, h.line, t.label(), t.origin.file)
        new = Hit(h.cls, h.what, h.file, h.line, h.where, t, checks, t.origin.func)
        old = self.results.get(key)
        if old is None and len(self.results) < MAX_RESULTS or old is not None and _better(new, old):
            self.results[key] = new

    # ── calls into the project ───────────────────────────────────────────────

    def compose(self, a: Taint, t: Taint, file, line, note) -> Taint:
        """The caller's data ``a`` after what the function did to its parameter (``t``)."""
        trail = a.trail
        if trail is None or trail.n < MAX_WAY:
            trail = Step(trail, file, line, note)
            for s in t.trail.rows() if t.trail else ():
                if trail.line != s.line or trail.file != s.file:
                    trail = Step(trail, s.file, s.line, s.note)
        return Taint(a.origin, a.path, trail, a.clean | t.clean, a.marks | t.marks, max(a.cert, t.cert), a.pure and t.pure, a.sub + t.sub)

    def given(self, t: Taint, args: dict, line) -> Val:
        """The caller's value for the parameter part ``t`` means."""
        v = args.get(t.origin.index, NONE)
        for name in t.path:
            v = self.element(v) if name == "*" else self.member(v, name, line)
        return v

    def bound(self, t: Taint, args: dict, line) -> list:
        """Caller's taints that stand for the parameter part ``t`` means."""
        v = self.given(t, args, line)
        return deep(v) if "deep" in t.marks else list(v.taints)

    def filled(self, v: Val, args: dict, line, note, depth=0) -> Val:
        """A function's result with the caller's values in place of its parameters."""
        if not v.taints and not v.fields:
            return v if v.ref is None or v.ref[0] != "closure" else Val(ref=("func", v.ref[1]))
        file, out = self.fr.unit.file, []
        fields, typ = None, v.typ
        if v.ref is not None and v.ref[0] == "closure":
            return Val(ref=("func", v.ref[1]))                 # a function made by a function: read on its own
        for t in v.taints:
            if isinstance(t.origin, Sym):
                if t.pure and t.trail is None and not t.clean:
                    whole = args.get(t.origin.index)
                    for name in t.path:
                        whole = self.member(whole, name, line) if whole is not None else None
                    if whole is not None and (whole.fields or whole.typ or whole.ref) and fields is None:
                        fields, typ = dict(whole.fields) if whole.fields else None, typ or whole.typ
                for a in self.bound(t, args, line):
                    out.append(self.compose(a, t, file, line, note))
            else:
                out.append(t)
        if v.fields and depth < 4:
            had = fields or {}
            fields = {**had, **{k: merge(had[k], new) if k == "*" and k in had else new for k, f in v.fields.items() for new in (self.filled(f, args, line, note, depth + 1),)}}
        return Val(dedupe(out), fields, typ, None, v.text, NO)

    def call(self, func: ir.Func, args: list, kw: dict, this, line: int, cert: int = 0, nodes=(), st: State = None) -> Val:
        """Effect of calling a project function: its open paths are completed with the values given here."""
        s = self.summary(func)
        if s is None:
            return Val(dedupe(t.but(cert=2, pure=False) for a in args for t in deep(a)))
        bind: dict = {-1: this if this is not None else NONE}
        bind.update(enumerate(_bind(_params(func, self.project.lang(func.file)), args, kw)))
        where = dict(enumerate(nodes))
        keep = self.lang
        note = f"call {func.qual}()"
        self.lang = self.project.lang(func.file) or keep
        file = self.fr.unit.file
        for h in s.hits or ():
            if len(self.results) >= MAX_RESULTS:
                break
            if h.need:
                text = self.given(h.taint, bind, line).text
                if text and SQL_TEXT.search(text):
                    h = replace(h, need=False)
                elif text not in (None, "\0"):
                    continue
            for a in self.bound(h.taint, bind, line):
                if h.need and not isinstance(a.origin, Sym):
                    continue
                if self.known_hit(h, a):
                    continue
                got = self.compose(a, h.taint, file, line, note)
                if cleaned(got, h.cls):
                    self.blocked(h.cls, line, got)
                elif not self.fr.quiet:
                    self.hit(h, got.but(cert=max(got.cert, cert)), st.checks if st else ())
        out = self.filled(s.ret, bind, line, note)
        if cert:
            out = out.but(taints=tuple(t.but(cert=max(t.cert, cert)) for t in out.taints))
        self.lang = keep
        if st is not None:
            if s.stops and not cert:
                st.dead = True
            for (sym, path), classes in (s.always or {}).items():
                if sym.index in where:
                    self.clean_node(where[sym.index], classes, st, path)
            for i, (whole, v) in (s.outs or {}).items():
                node = where.get(i)
                if isinstance(node, (ir.Name, ir.Attr, ir.Index)):
                    self.leave_in(node, whole, self.filled(v, bind, line, note), st)
        if s.fields and this is not None:
            fields = {k: self.filled(f, bind, line, note) for k, f in s.fields.items()}
            self.last_fields = {k: f for k, f in fields.items() if f.taints or f.fields or f.typ or f.text}
        else:
            self.last_fields = None
        return out

    last_fields = None

    def leave_in(self, node, whole: bool, v: Val, st: State) -> None:
        """A function changed what it was given: a by-reference variable, or members of an object."""
        base = self.peek(node, st)
        if base is None or not whole and not v.fields:
            return
        new = v if whole else base.but(fields={**(base.fields or {}), **v.fields})
        if isinstance(node, ir.Name):
            st.env[node.id] = new
        else:
            self.put(node, new, st)

    def inline(self, func: ir.Func, st: State, args: list, line: int, rows=None, kw=None, home: State = None) -> Val:
        """Read a callback where it stands: it sees and changes the variables around it."""
        fr = self.fr
        if fr.inline >= MAX_INLINE:
            return NONE
        fr.ran.add(id(func))
        fr.inline += 1
        exits, breaks, nexts, yields, outer = fr.exits, fr.breaks, fr.nexts, fr.yields, fr.func
        fr.exits, fr.breaks, fr.nexts, fr.yields = [], [], [], []
        one = st.copy()
        if home is not None and home is not st:                # variables around the place where it was written
            for k, v in home.env.items():
                one.env.setdefault(k, v)
        found, _ = sources.ENTRY[self.lang](fr.unit, func, self.project)
        names = set()
        for p, v in zip(func.params, _bind(func.params, args, kw or {})):
            self.param(p, v, {**found, **(rows or {})}, one, line)
            names |= _bound(p.name)
        before = dict(one.env)
        fr.func = func if func.name or outer is None or not outer.name else outer
        try:
            self.block(func.body, one)
            ret = _result(fr)
        finally:
            fr.exits, fr.breaks, fr.nexts, fr.yields, fr.func = exits, breaks, nexts, yields, outer
            fr.inline -= 1
        if self.lang == "js":
            own = names | _declared(func.body)
            for k, v in one.env.items():
                if k not in own and before.get(k) is not v and k in st.env:
                    st.env[k] = merge(st.env[k], v)
        return ret


def _real(v: Val, depth: int = 0):
    """``v`` with only the data whose origin is known, or None when it has none."""
    taints = tuple(t for t in v.taints if not isinstance(t.origin, Sym))
    fields = {k: r for k, f in (v.fields or {}).items() if (f.taints or f.fields) and (r := _real(f, depth + 1)) is not None} if depth < 4 else {}
    return Val(taints, fields or None, v.typ) if taints or fields else None


def _params(func: ir.Func, lang: str) -> list:
    """Parameters that a call fills (not the object itself)."""
    return [p for p in func.params if p.type not in ("self", "cls")] if lang == "py" else func.params


def _bind(params: list, args: list, kw: dict) -> list:
    """The value for each parameter of a call, NONE where nothing is given."""
    out, rest = [], dict(kw)
    more = rest.pop("**", None)                                # f(**options)
    if more is not None:
        rest = {**(more.fields or {}), **rest}
    for i, p in enumerate(params):
        name = p.name.lstrip("$") if isinstance(p.name, str) else None
        if p.rest == "*":
            out.append(Val((), {str(n): a for n, a in enumerate(args[i:])}))
        elif p.rest == "**":
            out.append(Val(more.taints if more is not None else (), rest))
        elif name is not None and name in rest:
            out.append(rest.pop(name))
        elif i < len(args):
            out.append(args[i])
        else:
            out.append(Val(part(more.taints, name)) if more is not None and more.taints and name else NONE)
    return out


def _result(fr) -> Val:
    """What the function gives back on any way out; a generator gives a collection of what it yields."""
    rows = [v for v, _, _ in fr.exits]
    if fr.yields:
        item = fr.yields[0]
        for v in fr.yields[1:]:
            item = merge(item, v)
        return Val((), {"*": item})
    ret = rows[0] if rows else NONE
    for v in rows[1:]:
        ret = merge(ret, v)
    return ret


def _keys(v: Val) -> set:
    return {t.key() for t in deep(v)}


def _common(rows) -> dict:
    """What holds on every way."""
    out = None
    for valid in rows:
        out = dict(valid) if out is None else {k: c for k in out.keys() & valid.keys() if (c := out[k] & valid[k])}
    return out or {}


def _bound(x) -> set:
    if isinstance(x, str):
        return {x}
    if isinstance(x, ir.Name):
        return {x.id}
    if isinstance(x, ir.Map):
        return set().union(*(_bound(v) for _, v in x.pairs)) if x.pairs else set()
    if isinstance(x, ir.Seq):
        return set().union(*(_bound(v) for v in x.items)) if x.items else set()
    if isinstance(x, (ir.Set, ir.Star)):
        return _bound(x.target if isinstance(x, ir.Set) else x.value)
    return set()


def _declared(rows, depth=0) -> set:
    """Names that statements of a callback declare (``const x``)."""
    out: set = set()
    for s in rows if depth < 12 else ():
        if isinstance(s, ir.Do) and isinstance(s.value, ir.Set) and s.value.op == ":":
            out |= _bound(s.value.target)
        elif isinstance(s, ir.If):
            out |= _declared(s.body, depth + 1) | _declared(s.orelse, depth + 1)
        elif isinstance(s, (ir.Loop, ir.Try)):
            out |= _declared(s.body, depth + 1)
    return out


def _is_mapping(node, v) -> bool:
    """Python iterates over the keys of a mapping."""
    return v is not None and v.typ == "request" or isinstance(node, ir.Attr) and node.name in ("args", "form", "GET", "POST", "headers", "cookies", "COOKIES")


def _possible(t: Taint, cls: str) -> bool:
    """This kind of input can do harm in this class: an address in the victim's browser sends no server-side request, an
    uploaded file's name has no folder in PHP, and only a parsed body holds objects with operators."""
    kind = t.origin.kind
    if t.origin.browser:
        return cls in ("xss", "code", "redirect") and not (cls == "redirect" and "own" in t.marks and t.pure)
    if cls == "nosql":
        return t.pure and kind == "input" and re.search(r"json|data|body|query", t.origin.label) is not None
    return cls not in ("path", "include", "ssrf") if kind == "file" else cls != "upload"


def _better(a: Hit, b: Hit) -> bool:
    return (a.taint.cert, a.taint.trail.n if a.taint.trail else 0, len(a.checks)) < (b.taint.cert, b.taint.trail.n if b.taint.trail else 0, len(b.checks))


assert set(SET_SINKS.values()) <= set(CLASSES)
