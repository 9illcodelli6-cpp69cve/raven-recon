"""PHP files that are addresses themselves: ``/admin/delete.php``, and plugin files that run when called directly."""
from __future__ import annotations

import posixpath
import re

from .behaviour import Body
from .model import METHODS, Guard, Result, Route
from .phplib import _GLOBALS, Code

MAX_PAGES = 5000
_WEB = ("public_html", "public", "htdocs", "www", "html", "web", "webroot", "httpdocs")
_INPUT = re.compile(r"\$_(?:GET|POST|REQUEST|FILES)\b|php://input|filter_input\(")
_CLOSED = re.compile(r"defined\s{0,9}\(\s{0,9}['\"](?:ABSPATH|WPINC|WP_UNINSTALL_PLUGIN|[A-Z_]{3,40})['\"]")
_PLUGIN = re.compile(r"(?im)^[ \t/*#@]{0,20}Plugin Name:")


def _root(names: list) -> tuple:
    """``(web root folder with a trailing slash, whether it is known to be one)``."""
    folders = {posixpath.dirname(n) for n in names}
    for word in _WEB:
        got = sorted((f for f in folders if posixpath.basename(f) == word), key=len)
        if got:
            return got[0] + "/", True
    tops = sorted((posixpath.dirname(n) for n in names if posixpath.basename(n) == "index.php"), key=lambda f: (f.count("/") if f else -1, f))
    return (tops[0] + "/" if tops and tops[0] else "", bool(tops))


def _top(s) -> list:
    """Tokens of a file outside functions and classes."""
    out, i = [], 0
    while i < s.n:
        if s.t[i] in ("function", "class", "trait", "interface") and s.k[i] == "i" and s.k[i + 1] == "i" and s.t[i - 1] not in ("::", "->", "new"):
            while i < s.n and s.t[i] not in ("{", ";"):
                i = s.m[i] + 1 if s.m[i] > i else i + 1
            i = s.end(i) + 1 if s.t[i] == "{" else i + 1
            continue
        out.append(i)
        i += 1
    return out


def extract(tree, res: Result) -> list:
    if any(r.framework in ("laravel", "symfony") for r in res.routes):
        return []
    names = [n for n in sorted(tree.texts) if tree.lang(n) == "php"]
    plugins = [posixpath.dirname(n) for n in names if _PLUGIN.search(tree.texts[n][:8000])]
    wordpress = bool(plugins) or any(r.framework == "wordpress" for r in res.routes)
    root, known = _root(names) if not wordpress else ("", False)
    code = Code(tree, res)

    def include(body: Body, a: int, b: int):
        """File behind ``require __DIR__ . "/auth.php"``."""
        words = [body.src.t[x] for x in range(a, b) if body.src.k[x] == "s" and body.src.t[x].endswith((".php", ".inc"))]
        if not words:
            return None
        tail = words[-1].lstrip("/")
        for folder in (posixpath.dirname(body.src.name), root.rstrip("/"), ""):
            name = posixpath.normpath(posixpath.join(folder, tail))
            s = tree.src(name) if name in tree.texts else None
            if s:
                return Body(s, 0, s.n, (), "page", s, name)
        return None

    code.judge.include = include
    left = 0
    for name in names:
        text = tree.texts[name]
        if not _INPUT.search(text) or not name.startswith(root) or wordpress and (_CLOSED.search(text) or "ABSPATH" in text):
            continue
        s = tree.src(name)
        if s is None:
            continue
        top = _top(s)
        used = {s.t[i] for i in top if s.t[i] in _GLOBALS}
        if not used and not any(s.t[i] == "php://input" for i in top):
            continue
        if left >= MAX_PAGES:
            res.dropped += 1
            continue
        left += 1
        asked = {s.t[i] for i in top if s.k[i] == "s" and s.t[i] in METHODS and "REQUEST_METHOD" in s.t[max(i - 12, 0):i]}
        methods = tuple(m for m in METHODS if m in asked) or tuple(m for m, on in (("GET", used & {"$_GET", "$_REQUEST", "$_COOKIE"}), ("POST", used & {"$_POST", "$_FILES"} or not used)) if on)
        if wordpress:
            folder = max((p for p in plugins if not p or name.startswith(p + "/")), key=len, default=None)
            path = "/wp-content/plugins/" + (name if folder is None else posixpath.basename(folder) + name[len(folder):] if folder else name)
            sure = bool(folder)
        else:
            path, sure = "/" + name[len(root):], known
        body = Body(s, 0, s.n, (), "page", s, name)
        verdict = code.judge.judge(body)
        guards = [Guard("check before the page runs", "handler", verdict.kind, "body", verdict.why, verdict.at)] if verdict.protects or verdict.kind == "csrf" else \
            [Guard("a condition at the top of the page", "handler", "unknown", "body", verdict.why, verdict.at)] if verdict.kind == "unknown" and verdict.refuses else []
        params = [{"name": n, "in": w, "type": "string", "required": False} for (n, w) in dict.fromkeys((s.t[i + 2], _GLOBALS[s.t[i]]) for i in top if s.t[i] in _GLOBALS and s.t[i + 1] == "[" and s.k[i + 2] == "s")][:60]
        for m in methods:
            res.add(Route("php", m, path, posixpath.basename(name), name, 1, [dict(p) for p in params if not (m == "GET" and p["in"] == "body")], list(guards), (root or name.partition("/")[0]) + "pages" if not wordpress else "plugin files",
                          mounted=sure, body=(s, 0, s.n)))
        label = f"{'/'.join(methods)} {path}"
        change = code.changes(body)
        if verdict.flaw == "goes on after refusing":
            res.lead_at("redirect_without_exit", "low", "Page goes on after it refused the request", f"{label}: {verdict.why}. After header(\"Location: ...\") or an error answer without exit, PHP runs the rest of the file", name, 1, label)
        elif change and not verdict.protects and not guards and not any(w in name.lower() for w in ("login", "install", "register", "contact", "webhook")):
            res.lead_at("public_write", "low", "Page open to everyone changes data" if not wordpress else "Plugin file changes data when it is called directly",
                        f"{label} reaches {change} and no login check was seen before it" + (" (the file has no ABSPATH check)" if wordpress else ""), name, 1, label)
    return []
