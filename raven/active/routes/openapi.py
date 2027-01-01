"""The routes as an OpenAPI 3 document that ``scan --import`` and ``apitest --spec`` read."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from .model import ANY, Result

MAX_OPERATIONS = 10_000             # what the importer reads
_SCHEMA = {"integer": {"type": "integer"}, "number": {"type": "number"}, "boolean": {"type": "boolean"}, "uuid": {"type": "string", "format": "uuid"},
           "date": {"type": "string", "format": "date"}}
_BODY = frozenset(("POST", "PUT", "PATCH"))


def check_base(url: str) -> str:
    """A usable server URL without a trailing slash."""
    u = urlsplit(url.strip())
    if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password or u.query or u.fragment or re.search(r"[\s<>\"{}\\]", url.strip()):
        raise ValueError("base_url must be an absolute http(s) URL without credentials, query or fragment")
    return url.strip().rstrip("/")


def sample(name: str, type_: str):
    """A harmless value that fits the parameter."""
    low = name.lower()
    if type_ in ("integer", "number"):
        return 1
    if type_ == "boolean":
        return True
    if type_ == "uuid" or "uuid" in low or "guid" in low:
        return "00000000-0000-4000-8000-000000000001"
    if type_ == "objectid":
        return "000000000000000000000001"
    if type_ == "date" or low.endswith("date"):
        return "2024-01-01"
    if "email" in low:
        return "user@example.com"
    if re.search(r"(?:^|_)(?:id|pk|no|num|number|page|limit|offset|size|count|year|index)$", low) or re.search(r"[a-z](?:Id|ID|No)$", name):
        return 1
    if low in ("locale", "lang", "language"):
        return "en"
    return "test"


def _schema(p: dict) -> dict:
    value = sample(p["name"], p["type"])
    base = _SCHEMA.get(p["type"]) or {"type": "integer" if isinstance(value, int) and not isinstance(value, bool) else "string"}
    return {**base, "example": value}


def document(res: Result, base_url: str = "", title: str = "routes read from source", unmounted: bool = False) -> tuple:
    """``(document, routes left out)``. Server actions have no address; routers whose mount point is unknown are
    left out unless ``unmounted``, because their paths are incomplete."""
    paths: dict = {}
    left = count = 0
    secured = False
    for r in res.routes:
        if r.action or not r.mounted and not unmounted or count >= MAX_OPERATIONS or not r.path.startswith("/") or len(r.path) > 2000:
            left += not r.action
            continue
        item = paths.setdefault(r.path, {})
        method = "get" if r.method == ANY else r.method.lower()
        if method in item:
            continue
        count += 1
        names = re.findall(r"\{([^{}]+)\}", r.path)
        known = {p["name"]: p for p in r.params if p["in"] == "path"}
        params = [{"name": n, "in": "path", "required": True, "schema": _schema(known.get(n, {"name": n, "type": "string"}))} for n in names]
        params += [{"name": p["name"], "in": p["in"], "required": bool(p["required"]), "schema": _schema(p)} for p in r.params if p["in"] in ("query", "header", "cookie")]
        op = {"operationId": f"{method}_{count}", "summary": (r.handler or r.path)[:200], "x-raven-source": f"{r.file}:{r.line}", "responses": {"default": {"description": "unknown"}}}
        if r.binds and r.binds["fields"]:
            op["x-raven-extra-fields"] = r.binds["fields"]
        if params:
            op["parameters"] = params
        fields = [p for p in r.params if p["in"] == "body"]
        if method.upper() in _BODY and fields:
            op["requestBody"] = {"content": {"application/json": {"schema": {"type": "object", "properties": {p["name"]: _schema(p) for p in fields},
                                                                              "required": [p["name"] for p in fields if p["required"]]}}}}
            if not op["requestBody"]["content"]["application/json"]["schema"]["required"]:
                del op["requestBody"]["content"]["application/json"]["schema"]["required"]
        if r.method == ANY:
            op["x-raven-any-method"] = True
        if r.protected:
            op["security"] = [{"session": []}]
            op["x-raven-guards"] = [g.name for g in r.effective][:10]
            secured = True
        item[method] = op
    doc = {"openapi": "3.0.3", "info": {"title": title, "version": "0"}, "paths": {p: i for p, i in paths.items() if i}}
    if base_url:
        doc["servers"] = [{"url": check_base(base_url)}]
    if secured:
        doc["components"] = {"securitySchemes": {"session": {"type": "http", "scheme": "bearer", "description": "a guard was seen in the source; the real scheme may differ"}}}
    return doc, left
