"""WordPress plugins and themes: REST routes, admin-ajax and admin-post actions, shortcodes and early hooks.

Who may call what, by WordPress' own rules: ``wp_ajax_x`` is open to every logged-in user, a subscriber included,
``wp_ajax_nopriv_x`` to everyone, and a REST route to everyone unless its ``permission_callback`` refuses. A nonce
proves that the request came from a page of the site, not that the user may do it, so it is listed as a CSRF check.
"""
from __future__ import annotations

import re

from .behaviour import Body, guard
from .django import regex_path
from .model import ANY, METHODS, Guard, Result, Route, template
from .phplib import Code

HINT = r"\b(?:register_rest_route|add_shortcode|add_action|add_filter)\b"
_SETS = {"READABLE": ("GET",), "CREATABLE": ("POST",), "EDITABLE": ("POST", "PUT", "PATCH"), "DELETABLE": ("DELETE",), "ALLMETHODS": ("GET", "POST", "PUT", "PATCH", "DELETE")}
_NONCE = frozenset(("check_ajax_referer", "check_admin_referer", "wp_verify_nonce"))
# Hooks that run on requests nobody has checked; admin_init also runs for admin-ajax.php and admin-post.php without a login.
_EARLY = frozenset("init wp_loaded admin_init template_redirect parse_request plugins_loaded wp setup_theme after_setup_theme".split())
_AJAX = re.compile(r"^(wp_ajax|admin_post)_(nopriv_)?(.+)$", re.S)


class WordPress:
    def __init__(self, tree, res: Result):
        self.tree, self.res = tree, res
        self.code = Code(tree, res)
        self.actions: dict = {}                     # (kind, action) -> rows of (nopriv, s, i, shown, body)

    def keys(self, s, a: int) -> dict:
        """``{key: range of the value}`` of an array literal, or None when it is none."""
        paren = a if s.t[a] == "[" else a + 1 if s.t[a] == "array" and s.t[a + 1] == "(" else -1
        if paren < 0:
            return None
        return {(s.t[x] if s.k[x] == "s" and s.t[x + 1] == "=>" else n): ((x + 2, y) if s.t[x + 1] == "=>" else (x, y)) for n, (x, y) in enumerate(s.args(paren))}

    def literal(self, s, a: int, b: int) -> tuple:
        """The array literal a variable was given in the same function."""
        if b - a == 1 and s.t[a].startswith("$"):
            at = next((i for i in range(a - 1, max(a - 3000, 0), -1) if s.t[i] == s.t[a] and s.t[i + 1] == "=" and s.t[i + 2] in ("[", "array")), -1)
            if at >= 0:
                return at + 2, b
        return a, b

    def envs(self, s, i: int) -> list:
        """Values of the loop variables around token ``i``: one dict per element, for ``foreach ($list as $name)``."""
        brace = s.block_of(i)
        for _ in range(4):
            head = s.m[brace - 1] if brace > 0 and s.t[brace - 1] == ")" else -1
            if head > 0 and s.t[head - 1] == "foreach":
                mark = next((x for x in range(head, brace) if s.t[x] == "as"), -1)
                keys = self.keys(s, self.literal(s, head + 1, mark)[0]) if mark > 0 else None
                if keys:
                    names = [s.t[x] for x in range(mark + 1, brace - 1) if s.t[x].startswith("$")]
                    value = lambda r: s.t[r[0]] if s.k[r[0]] == "s" else ""
                    return [{names[0]: k, names[1]: value(r)} if len(names) > 1 else {names[0]: value(r) or str(k)} for k, r in list(keys.items())[:300]] if names else [{}]
            if brace < 0:
                break
            brace = s.block_of(brace)
        return [{}]

    # ── REST ─────────────────────────────────────────────────────────────────

    def rest(self, s, i: int) -> None:
        args = s.args(i + 1)
        if len(args) < 2:
            return
        for env in self.envs(s, i):
            space, tail = self.code.text(s, *args[0], env), self.code.text(s, *args[1], env)
            path = regex_path(tail) if tail is not None else None
            if space is None or path is None:
                self.res.skip("wordpress", s, i, s.raw(i, s.end(i + 1) + 1, 160), "the path is computed at run time")
                continue
            full, params = template("/wp-json/" + space.strip("/") + "/" + path.lstrip("/"), "angle")
            top = self.keys(s, self.literal(s, *args[2])[0]) if len(args) > 2 else {}
            if top is None:
                self.add(s, i, (ANY,), full, params, "?", [], None, blind="its options are not written at the call")
                continue
            rows = [r for k, r in top.items() if isinstance(k, int) and self.keys(s, self.literal(s, *r)[0]) is not None]
            for opts in [self.keys(s, self.literal(s, *r)[0]) for r in rows] or [top]:
                if "callback" in opts or "methods" in opts or "permission_callback" in opts:
                    self.endpoint(s, i, full, params, opts, top, env)

    def endpoint(self, s, i: int, path: str, params: list, opts: dict, top: dict, env: dict) -> None:
        methods = ("GET",)
        if "methods" in opts:
            a, b = opts["methods"]
            words = [w for x in range(a, b) for w in (re.split(r"[\s,|]+", s.t[x].upper()) if s.k[x] == "s" else _SETS.get(s.t[x], ()))]
            methods = tuple(dict.fromkeys(w for w in words if w in METHODS)) or (ANY,)
        shown, body = self.code.callback(s, *opts["callback"], env) if "callback" in opts else ("?", None)
        label = f"{'/'.join(methods)} {path}"
        if "permission_callback" not in opts:
            perm = Guard("no permission_callback", "route", "other", "body", "WordPress then lets everyone call the route", f"{s.name}:{s.line(i)}")
            self.res.lead("permission_missing", "low" if set(methods) - {"GET"} or body and self.code.changes(body) else "info", "REST route without a permission_callback",
                          f"{label} -> {shown} has no permission_callback, so WordPress lets everyone call it and only logs a notice", s, i, label)
        else:
            a, b = opts["permission_callback"]
            if s.k[a] == "s" and s.t[a] in ("__return_true", "__return_false"):
                perm = Guard(s.t[a], "route", "public" if s.t[a] == "__return_true" else "role", "body")
            else:
                name, check = self.code.callback(s, a, b, env, "bool")
                verdict = self.code.judge.judge(check) if check else None
                perm = guard(self.res, f"permission_callback {name}", "route", name.rpartition("::")[2], verdict)
                if verdict is None and perm.kind == "other":
                    perm = Guard(perm.name, "route", "unknown", "", "its code is not in the tree")
                elif verdict is not None and verdict.kind == "open":
                    perm = Guard(perm.name, "route", "other", "body", verdict.why, verdict.at)
        fields = self.keys(s, opts.get("args", top.get("args", (0, 0)))[0]) if "args" in opts or "args" in top else None
        declared = [str(k) for k in (fields or {}) if isinstance(k, str)]
        self.add(s, i, methods, path, params, shown, [perm], body, declared)

    # ── actions ──────────────────────────────────────────────────────────────

    def action(self, s, i: int) -> None:
        args = s.args(i + 1)
        if len(args) < 2:
            return
        for env in self.envs(s, i):
            hook = self.code.text(s, *args[0], env)
            if hook is None:
                raw = s.raw(*args[0])
                if "wp_ajax_" in raw or "admin_post_" in raw:
                    self.res.skip("wordpress", s, i, s.raw(i, s.end(i + 1) + 1, 160), "the action name is computed at run time")
                continue
            m = _AJAX.match(hook)
            if m:
                shown, body = self.code.callback(s, *args[1], env)
                self.actions.setdefault((m[1], m[3]), []).append((bool(m[2]), s, i, shown, body))
            elif hook in _EARLY:
                shown, body = self.code.callback(s, *args[1], env)
                used = self.code.sources(body) - {"$_COOKIE"} if body else set()
                if used and self.code.changes(body):
                    self.add(s, i, (("GET",) if used == {"$_GET"} else ("POST",)), f"(hook {hook}: {shown})", [], shown, [Guard(f"{hook} hook (runs without a login)", "router", "other")], body, action=True)

    def flush(self) -> None:
        for (kind, name), rows in self.actions.items():
            page = "admin-ajax.php" if kind == "wp_ajax" else "admin-post.php"
            bare = {id(r[4]) if r[4] else r[3] for r in rows if r[0]}
            done: set = set()
            for nopriv, s, i, shown, body in sorted(rows, key=lambda r: not r[0]):
                key = (shown, body.a if body else 0)
                if key in done or not nopriv and (id(body) if body else shown) in bare:
                    continue
                done.add(key)
                used = self.code.sources(body) if body else set()
                methods = ("GET",) if used and used <= {"$_GET", "$_COOKIE"} else ("POST",)
                who = Guard(f"{kind}_nopriv_ (everyone)", "router", "public", "body") if nopriv else Guard(f"{kind}_ (any logged-in user)", "router", "auth", "body", "a subscriber account is enough")
                self.add(s, i, methods, f"/wp-admin/{page}?action={name}", [], shown, [who], body)

    def shortcode(self, s, i: int) -> None:
        args = s.args(i + 1)
        tag = self.code.text(s, *args[0]) if len(args) > 1 else None
        if tag:
            shown, body = self.code.callback(s, *args[1])
            names = []
            for part in self.code.spans(body, 0) if body else ():
                t = part.src
                names += [x for j in range(part.a, part.b) if t.t[j] == "shortcode_atts" for x in (self.keys(t, j + 2) or {}) if isinstance(x, str)]
            # anybody who can write a post or a comment that is rendered chooses the attributes
            self.add(s, i, ("GET",), f"(shortcode {tag})", [], shown, [Guard("shortcode (attributes set by any author)", "router", "other")], body, names, action=True)

    # ── output ───────────────────────────────────────────────────────────────

    def add(self, s, i, methods, path, params, shown, guards, body, declared=(), action=False, blind="") -> None:
        nonce = change = ""
        if body:
            verdict = self.code.judge.judge(Body(body.src, body.a, body.b, body.params, "page", body.ref, body.name))
            nonce, change = self.code.calls(body, _NONCE), self.code.changes(body)
            if verdict.protects:
                guards = [*guards, Guard("check in the handler", "handler", verdict.kind, "body", verdict.why, verdict.at)]
            if nonce:
                guards = [*guards, Guard("nonce " + nonce.split(" ")[0], "handler", "csrf", "body", "a nonce is not a permission check", nonce.split(" ")[1])]
            have = {p["name"] for p in params}
            where = "query" if methods == ("GET",) else "body"
            params = params + [{**p, "in": p["in"] or where} for p in self.code.reads(body, [p for p in body.params if p]) if p["name"] not in have | {"action"}]
        have = {p["name"] for p in params}
        params = params + [{"name": n, "in": "query" if methods == ("GET",) else "body", "type": "string", "required": False} for n in declared if n not in have]
        blind = blind or ("" if body or action else "the callback was not found in the tree")
        first = None
        for m in methods:
            r = Route("wordpress", m, path, shown, s.name, s.line(i), [dict(p) for p in params], list(guards),
                      "" if action else f"{s.name}:{'rest' if path.startswith('/wp-json') else 'actions'}", action=action, blind=blind,
                      body=(body.src, body.a, body.b) if body else None)
            self.res.add(r)
            first = first or r
        if not body or not change:
            return
        label = f"{'/'.join(methods)} {path}"
        role = any(g.kind == "role" for g in guards)
        login = any(g.kind == "auth" for g in guards)
        if role:
            return
        unsure = any(g.kind == "unknown" for g in guards)
        who = "every logged-in user, a subscriber included," if login else "everyone"
        nonce = nonce or next((g.name for g in guards if g.kind == "csrf"), "")
        if unsure or any(g.name == "no permission_callback" for g in guards):
            return
        if nonce:
            self.res.lead("nonce_only", "low", "Action that changes data checks a nonce but no capability",
                          f"{label} -> {shown} can be called by {who} and reaches {change}. It checks {nonce}; a nonce stops CSRF, it is not an authorisation check. See who gets the nonce printed", s, i, label)
        elif login:
            self.res.lead("login_only", "low", "Action that changes data checks no capability", f"{label} -> {shown} can be called by {who} and reaches {change}; no current_user_can() was seen on the way", s, i, label)
        elif not action or "hook" in path:
            self.res.lead("public_write", "low", "Action open to everyone changes data", f"{label} -> {shown} can be called without a login and reaches {change}; no capability check and no nonce was seen on the way", s, i, label)


def extract(tree, res: Result) -> list:
    wp = WordPress(tree, res)
    for s in tree.find("php", HINT):
        for i in range(s.n):
            if s.k[i] != "i" or s.t[i + 1] != "(" or s.t[i - 1] in ("->", "::", "function"):
                continue
            if s.t[i] == "register_rest_route":
                wp.rest(s, i)
            elif s.t[i] in ("add_action", "add_filter"):
                wp.action(s, i)
            elif s.t[i] == "add_shortcode":
                wp.shortcode(s, i)
    wp.flush()
    return []
