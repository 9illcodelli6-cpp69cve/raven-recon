"""Odoo controllers: ``@http.route`` with its ``auth``, ``csrf`` and ``methods``, and what ``sudo()`` does behind it.

``auth="user"`` lets in every login, portal users included; ``sudo()`` then switches the record rules off. A record
taken by an id from the request with ``sudo()`` is therefore the first thing to read in an Odoo module.
"""
from __future__ import annotations

import re

from .behaviour import Body
from .model import ANY, METHODS, Guard, Result, Route, template
from .python import Def, PyFile, PyProgram

HINT = r"(?m)^\s{0,40}@(?:http\.)?route\(|from odoo(?:\.http)? import|from openerp"
# Calls that compare a record with the caller: an access token, the partner, the record rules.
_CHECKS = re.compile(r"^(?:_document_check_access|check_access(?:_rights|_rule|_token)?|_check_access|consteq|compare_digest|check_signature|_verify\w*|has_group|user_has_groups|_portal_ensure_token)$")
_WRITES = frozenset(("write", "create", "unlink", "message_post", "toggle_active", "copy"))


def _truth(s, rng) -> str:
    return s.t[rng[0]] if rng and rng[1] - rng[0] == 1 else ""


class Odoo:
    def __init__(self, tree, res: Result):
        self.tree, self.res = tree, res
        self.prog = PyProgram(tree, res)
        self.routes: dict = {}                      # method name -> decorator options of the first declaration

    def read(self, f: PyFile) -> None:
        for cls in f.defs.values():
            if not cls.is_class:
                continue
            for name, d in cls.members().items():
                deco = next((x for x in d.decos if x[0] in ("http.route", "route", "odoo.http.route") and x[1] >= 0), None)
                if deco:
                    self.route(f, cls, name, d, deco)

    def route(self, f: PyFile, cls: Def, name: str, d: Def, deco) -> None:
        s, paren, at = f.src, deco[1], deco[2]
        plain = s.plain_args(paren)
        rng = plain[0] if plain else s.named_arg(paren, ("route",))
        if rng is None:                              # @http.route() on an override keeps the options of the parent
            self.res.skip("odoo", s, at, f"{cls.name}.{name} @route()", "an override: paths and auth are those of the parent controller")
            return
        paths = [self.tree.string(s, *r) for r in s.args(rng[0])] if s.t[rng[0]] in ("[", "(") else [self.tree.string(s, *rng)]
        opt = {n: _truth(s, s.named_arg(paren, (n,))) for n in ("auth", "type", "csrf", "website", "cors")}
        auth, kind = opt["auth"] or "user", opt["type"] or "http"
        methods = self.prog.methods(f, s.named_arg(paren, ("methods",)))
        params = self.params(d)
        body = Body(d.src, d.a, d.b, tuple(p[0] for p in d.params()), "falls", f, name)
        shown = f'auth="{auth}"' + ("" if opt["auth"] else " (default)")
        mark = {"user": Guard(shown, "route", "auth", "body", "every login, portal users included"), "public": Guard(shown, "route", "public", "body"), "none": Guard(shown, "route", "public", "body")}.get(
            auth, Guard(shown, "route", "role" if auth == "admin" else "unknown" if auth and not auth.isidentifier() else "auth", "name", "an auth method of the project or of a module"))
        guards = [mark, *self.prog.decorator_guards(f, [x for x in d.decos if x is not deco]), *self.prog.judge.handler(body)]
        writes = not methods or bool(set(methods) - {"GET", "HEAD", "OPTIONS"})
        if kind == "http" and writes and opt["csrf"] != "False":
            guards.append(Guard("csrf (on by default)", "route", "csrf", "body"))
        verbs = methods or (("POST",) if kind in ("json", "jsonrpc") else (ANY,))
        label = ""
        for path in paths[:50]:
            if path is None:
                self.res.skip("odoo", s, at, s.raw(*rng), "the path is computed at run time")
                continue
            full, names = template(path if path.startswith("/") else "/" + path, "angle")
            have = {p["name"] for p in names}
            for verb in verbs:
                where = "query" if verb == "GET" else "body"
                self.res.add(Route("odoo", verb, full, f"{cls.name}.{name}", s.name, s.line(at), [dict(p) for p in names] + [{**p, "in": where} for p in params if p["name"] not in have],
                                   list(guards), f"{s.name}:{cls.name}", body=(d.src, d.a, d.b)))
            label = label or f"{'/'.join(verbs)} {full}"
        if label:
            self.judge(s, at, label, f"{cls.name}.{name}", auth, kind, opt["csrf"] == "False" and writes, body, {p["name"] for p in params} | {n for p in paths if p for n in re.findall(r"(\w+)>", p)})

    def params(self, d: Def) -> list:
        out = [{"name": n, "in": "body", "type": "string", "required": default is None} for n, _, default in d.params() if n not in ("self", "cls") and not self._starred(d, n)]
        extra = next((n for n, _, _ in d.params() if self._starred(d, n)), "")
        s, seen = d.src, {p["name"] for p in out}
        for i in range(d.a, min(d.b, d.a + 4000)):
            name = ""
            if extra and s.t[i] == extra:            # kw.get("x"), post["x"]
                name = s.t[i + 4] if s.t[i + 2] in ("get", "pop") and s.k[i + 4] == "s" else s.t[i + 2] if s.t[i + 1] == "[" and s.k[i + 2] == "s" else ""
            elif s.t[i] == "params" and s.t[i - 1] == ".":
                name = s.t[i + 4] if s.t[i + 2] == "get" and s.k[i + 4] == "s" else s.t[i + 2] if s.t[i + 1] == "[" and s.k[i + 2] == "s" else ""
            if name and name not in seen and len(out) < 60:
                seen.add(name)
                out.append({"name": name, "in": "body", "type": "string", "required": False})
        return out

    @staticmethod
    def _starred(d: Def, name: str) -> bool:
        s = d.src
        return any(s.t[a] == "*" and name in s.t[a:b] for a, b in s.args(d.paren))

    def judge(self, s, at, label: str, shown: str, auth: str, kind: str, no_csrf: bool, body: Body, given: set) -> None:
        """Leads from the handler: a record by id with ``sudo()``, and a write without CSRF protection."""
        b = body.src
        check = sudo = write = ""
        tied = set(given)                            # names that hold something from the request
        for i in range(body.a, min(body.b, body.a + 6000)):
            x = b.t[i]
            if b.t[i + 1] == "=" and b.k[i] == "i" and b.first[i]:
                end = next((j for j in range(i + 2, min(i + 80, body.b + 1)) if b.first[j]), i + 2)
                if set(b.t[i + 2:end]) & tied:
                    tied.add(x)
            if b.k[i] != "i" or b.t[i + 1] != "(":
                continue
            if _CHECKS.match(x):
                check = check or x
            if x in _WRITES and b.t[i - 1] == ".":
                write = write or f"{x}() {b.name}:{b.line(i)}"
            elevated = x == "sudo" or x == "with_user" and "SUPERUSER_ID" in b.t[i:b.end(i + 1)]
            if elevated and not sudo:
                end = next((j for j in range(i + 1, min(i + 120, body.b + 1)) if b.first[j] and b.up[j] == b.up[i]), i + 120)
                start = next((j for j in range(i, body.a - 1, -1) if b.first[j]), body.a)
                if set(b.t[start:end]) & tied:
                    sudo = f"{b.raw(b.before(i)[1], min(end, i + 30), 90)} {b.name}:{b.line(i)}"
        if sudo and not check:
            who = "everyone" if auth in ("public", "none") else "every login, portal users included"
            self.res.lead("sudo_by_id", "low", "Odoo route reads or writes records with sudo() by a value of the request",
                          f"{label} -> {shown} ({auth}) can be called by {who}; {sudo} switches the record rules off for a value the caller chooses, and no access check was seen in the handler", s, at, label)
        if no_csrf and kind == "http" and auth == "user" and write:
            self.res.lead("csrf_off", "info", "Odoo route for logged-in users changes data with csrf=False", f"{label} -> {shown} has csrf=False and auth=\"user\", and calls {write}", s, at, label)


def extract(tree, res: Result) -> list:
    odoo = Odoo(tree, res)
    for s in tree.find("py", HINT):
        if re.search(r"\b(?:odoo|openerp)\b", s.text):
            f = odoo.prog.file(s.name)
            if f:
                odoo.read(f)
    return []
