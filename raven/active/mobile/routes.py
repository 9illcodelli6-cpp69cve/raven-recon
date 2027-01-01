"""Typed API routes from Retrofit annotations, the address they belong to, and seeds for ``scan`` and ``auto``.

Retrofit keeps the verb, the path and the names of query, form and header values as annotations of interface methods, so
they can be read without running or decompiling anything. When a shrinker renamed the annotation types, the paths are
still there but the verb is not: such routes are ``tentative`` and never become a request.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from urllib.parse import quote, urljoin, urlsplit

from ..http import Req
from .common import MAX_LIST, route_strength
from .flow import parameters

_PACKAGES = ("retrofit2.http.", "retrofit.http.")
_VERBS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"})
_JSON_NAMES = ("com.google.gson.annotations.SerializedName", "com.squareup.moshi.Json", "kotlinx.serialization.SerialName",
               "com.fasterxml.jackson.annotation.JsonProperty", "com.alibaba.fastjson.annotation.JSONField")
MAX_MODELS = 60_000


def _first(values: dict) -> str:
    """The text of an annotation with one value, whatever a shrinker calls that element."""
    texts = [v for v in values.values() if isinstance(v, str)]
    return values["value"] if isinstance(values.get("value"), str) else texts[0] if texts else ""


def class_routes(dex, cls, annotated, inventory: dict) -> list:
    """Adds the routes and JSON field names of a class to ``inventory``; returns the texts of its annotations."""
    texts = []
    names = {field: _first(values) for field, marks in annotated.fields.items() for kind, values in marks if kind in _JSON_NAMES}
    if len(inventory["models"]) < MAX_MODELS and not cls.name.startswith("kotlin"):
        fields = [n for n in dex.field_names(cls) if not n.startswith("$")][:80]
        if fields:
            inventory["models"][cls.name] = [names.get(n) or n for n in fields]
    for (name, desc), marks in annotated.methods.items():
        texts += [v for _, values in marks for v in values.values() if isinstance(v, str)]
        http = {kind.rsplit(".", 1)[-1]: values for kind, values in marks if kind.startswith(_PACKAGES)}
        types, per_parameter = parameters(desc), annotated.parameters.get((name, desc), [])
        row = None
        if http:
            row = _retrofit(http, per_parameter, types)
        elif len(marks) <= 3:
            row = _renamed(marks, per_parameter)
        if row and len(inventory["routes"]) < MAX_LIST:
            inventory["routes"].append({**row, "class": cls.name, "handler": name})
    return texts


def _route(method, path, confidence, **more) -> dict:
    path, _, query = path.partition("?")
    return {"method": method, "path": path, "query": [p.partition("=")[0] for p in query.split("&") if p], "fixed_query": query,
            "path_params": [], "body": [], "body_type": "", "encoding": "", "headers": [], "confidence": confidence, "url": "", "base_from": "",
            **more}


def _retrofit(http: dict, per_parameter: list, types: tuple):
    verb = next((v for v in _VERBS if v in http), "")
    if verb:
        path = _first(http[verb])
    elif "HTTP" in http:
        verb, path = str(http["HTTP"].get("method", "")).upper(), http["HTTP"].get("path", "")
    else:
        return None
    row = _route(verb, path if isinstance(path, str) else "", "firm")
    row["encoding"] = "form" if "FormUrlEncoded" in http else "multipart" if "Multipart" in http else ""
    fixed = http.get("Headers", {}).get("value", [])
    row["headers"] = [h.partition(":")[0].strip() for h in (fixed if isinstance(fixed, list) else [fixed]) if isinstance(h, str)]
    for position, marks in enumerate(per_parameter):
        for kind, values in marks:
            if not kind.startswith(_PACKAGES):
                continue
            what, name = kind.rsplit(".", 1)[-1], _first(values)
            if what in ("Query", "Field", "Part", "Header", "Path") and name:
                row[{"Query": "query", "Header": "headers", "Path": "path_params"}.get(what, "body")].append(name)
            elif what == "Body":
                # the last descriptors belong to the annotated parameters when a compiler added some in front
                at = position + len(types) - len(per_parameter)
                row["body_type"] = types[at][1:-1].replace("/", ".") if 0 <= at < len(types) and types[at][:1] == "L" else ""
                row["encoding"] = row["encoding"] or "json"
            elif what in ("QueryMap", "FieldMap", "HeaderMap", "PartMap", "QueryName"):
                row["open_ended"] = True       # further names are decided at run time
            elif what == "Url":
                row["dynamic"] = True
    return row


def _renamed(marks: list, per_parameter: list):
    """An annotation whose only value looks like a path, on a method whose parameters carry names."""
    for kind, values in marks:
        text = _first(values) if len(values) == 1 else ""
        if route_strength(text):
            names = [_first(vs) for group in per_parameter for _, vs in group if len(vs) <= 2 and _first(vs)]
            holes = [n for n in names if "{" + n + "}" in text]
            if route_strength(text) == 2 or names:
                return _route("", text, "tentative", path_params=holes, names=[n for n in names if n not in holes], annotation=kind)
    return None


def finish(inventory: dict, base_urls: dict, endpoints: list, in_scope) -> list:
    """Routes with their body fields and, where the package leaves no doubt, their full address.

    The address comes from the only ``baseUrl()`` call, from the only address in the same class, or from the only base
    address in scope, in that order. With several candidates the route stays without an address; nothing is guessed."""
    routes = inventory["routes"]
    seen = Counter(r[key] for r in routes if "annotation" in r for key in ("annotation", "class"))
    routes = [r for r in routes if "annotation" not in r or seen[r["annotation"]] > 1 or seen[r["class"]] > 1]    # one alone is no API
    near = defaultdict(set)
    for e in endpoints:
        if "{" not in e["url"] and not urlsplit(e["url"]).query:
            for where in e["where"]:
                near[where].add(e["url"])
    declared = {u for u in base_urls if u.startswith(("http://", "https://"))}
    scoped = {e["url"] for e in endpoints if e["in_scope"] and e["url"].endswith("/") and "{" not in e["url"]}
    for row in routes:
        row["body"] = row["body"] or inventory["models"].get(row["body_type"], [])
        if row["path"].startswith(("http://", "https://")):
            row["url"], row["base_from"] = row["path"], "the annotation"
            continue
        for bases, source in ((declared, "baseUrl()"), (near[row["class"]], "the same class"), (scoped, "the only base address in scope")):
            if len(bases) == 1 and not row.get("dynamic"):
                row["url"], row["base_from"] = urljoin(next(iter(bases)), row["path"]), source
                break
            if bases:
                row["base_candidates"] = sorted(bases)[:5]
                break
    for row in routes:
        row["in_scope"] = in_scope(row["url"]) if row["url"] else None
        row.pop("annotation", None)
    return sorted(routes, key=lambda r: (not r["in_scope"], r["class"], r["path"], r["method"]))


def seeds(routes: list, endpoints: list) -> tuple:
    """``(urls, left out)``: GET addresses in scope, and why the others are not among them.

    Query names become empty parameters. A path with a placeholder needs a value only the operator has."""
    from ..tools.crawl import dangerous
    urls, left, written = {}, [], set()
    for r in routes:
        if r["in_scope"] and r["method"] not in ("GET", ""):
            written.add(r["url"])
    for r in routes:
        if not r["in_scope"]:
            continue
        label, url = f"{r['method'] or '(verb unknown)'} {r['url']}", r["url"]
        if r["method"] != "GET":
            left.append((label, "only GET routes are seeds" if r["method"] else "the verb is not known"))
        elif "{" in url:
            left.append((label, "needs a value for " + ", ".join(r["path_params"] or ["the placeholder"])))
        elif dangerous(url):
            left.append((label, "the address sounds like an action"))
        else:
            query = "&".join([r["fixed_query"]] * bool(r["fixed_query"]) + [
                quote(n, safe="[]") + "=" for n in dict.fromkeys(r["query"]) if n + "=" not in r["fixed_query"]])
            urls[url + ("?" + query if query else "")] = None
    for e in endpoints:
        url = e["url"]
        if not e["in_scope"] or not url.lower().startswith("http") or url in written:
            continue
        if re.search(r"[{}$]|%(?![0-9A-Fa-f]{2})", url):
            left.append((url, "holds a placeholder"))
        elif not url.isascii() or "redacted" in url or "***" in url:
            left.append((url, "holds a value that looks like a secret"))
        elif dangerous(url):
            left.append((url, "the address sounds like an action"))
        else:
            urls.setdefault(url)
    return list(urls)[:MAX_LIST], left[:MAX_LIST]


def seed_text(data: dict) -> str:
    """The seeds as a file for ``--import``: one address per line, everything else behind ``#``."""
    lines = [f"# GET requests found in {data['package'] or 'the package'} {data['version_name']}, only for the hosts given as in scope.",
             "# Read offline, nothing was sent. raven-active scan --scope HOST --import THIS_FILE"]
    lines += data["seeds"] or ["# none"]
    if data["seeds_left_out"]:
        lines += ["#", "# left out:"] + [f"#   {row['route']}  ({row['why']})" for row in data["seeds_left_out"]]
    return "\n".join(line.replace("\r", " ").replace("\n", " ") for line in lines) + "\n"


def requests(data: dict, scope) -> list:
    """The seeds as requests, each checked again against the scope and ports of the run they are for."""
    return [Req(url) for url in data.get("seeds", ()) if scope.allows_url(url)]
