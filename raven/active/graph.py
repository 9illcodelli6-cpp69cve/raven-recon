"""Attack-surface graph: host -> origin -> endpoint -> parameter -> finding, technology or form.

Offline, no request. ``facts()`` turns what RAVEN already holds (Finding objects or dicts, scan and
tool JSON, passive signal rows, crawl and fingerprint output, plain URLs) into one flat list of
:class:`Fact`; :class:`Graph` places them on the surface; ``mermaid()`` draws a small part of it.

``raven.analyzers.endpoint_graph`` maps routes from a capture and is used here for the path
templates. ``raven.evidence_graph`` records provenance between stored rows. Neither relates a
finding to the cookie, technology or second finding next to it, which is what this module is for.

Limits: "site" is the registrable-domain heuristic of ``raven.analyzers.redirects`` plus a short
list of shared hosting names, not the Public Suffix List. Query values are never kept for display.
Input is capped (``MAX_ITEMS`` read, ``MAX_FACTS`` kept, ``MAX_NODES`` drawn) and every cut is noted.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from itertools import islice
from urllib.parse import parse_qsl, urljoin, urlsplit

from ..analysis import clean
from ..analyzers.endpoint_graph import route_template
from ..analyzers.redirects import registrable_domain
from ..scope import Scope, canonical_url
from ..security.redaction import redact
from .model import CONFIDENCES, SEVERITIES

MAX_ITEMS = 50_000              # entries read from the input
MAX_FACTS = 6_000
MAX_NODES = 4_000
MAX_DEPTH = 6                   # nesting followed in a tool result
MAX_MERMAID_NODES = 40
_SHARED_HOSTING = frozenset("""
amazonaws.com azurestaticapps.net azure.com windows.net cloudapp.azure.com run.app lovable.app replit.app replit.dev
railway.app deno.dev ngrok.app ngrok.dev trycloudflare.com webflow.io wixsite.com wordpress.com zendesk.com
freshdesk.com statuspage.io readme.io gitbook.io notion.site hubspotpagebuilder.com bubbleapps.io firebaseio.com
supabase.co streamlit.app hf.space netlify.com vercel.dev b-cdn.net fastly.net
""".split())
_STATIC = re.compile(r"\.(?:css|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|mp4|webp|map)$", re.I)


@dataclass(frozen=True, eq=False)
class Fact:
    """One thing known about the surface. ``url`` is where the effect is (an uploaded file's own address)."""

    id: str
    kind: str                   # finding | signal | technology | surface
    name: str                   # check id, signal kind, technology name, or surface.<url|form|script|oauth-request>
    title: str
    severity: str
    confidence: str
    url: str
    origin: str
    host: str
    site: str
    endpoint: str               # origin + path template
    method: str = "GET"
    param: str = ""
    point: str = ""
    cwe: str = ""
    location: str = ""
    detail: dict = field(default_factory=dict)

    @property
    def path(self) -> str:
        return urlsplit(self.url).path or "/"

    @property
    def rank(self) -> tuple:
        return (-CONFIDENCES.index(self.confidence), -SEVERITIES.index(self.severity), self.url, self.name, self.id)

    @property
    def where(self) -> str:
        """Method, address without query values, and the parameter: safe to print."""
        return f"{self.method} {shown_url(self.url)}" + (f" [{self.param}]" if self.param else "")


def shown_url(url: str) -> str:
    u = urlsplit(url)
    names = list(dict.fromkeys(k for k, _ in parse_qsl(u.query, keep_blank_values=True)))[:12]
    return clean(redact(f"{u.scheme}://{u.netloc}{u.path}") + ("?" + "&".join(f"{n[:40]}=" for n in names) if names else ""), 300)


def site_of(host: str) -> str:
    """Registrable domain; the host itself where neighbours belong to other people."""
    site = registrable_domain(host)
    return host if site in _SHARED_HOSTING else site


def _address(url) -> tuple:
    """``(url, origin, host, site)`` or None. Packages (``android://name/``) and ``tcp://`` ports count as origins."""
    if not isinstance(url, str) or not 0 < len(url) <= 8192:
        return None
    url = re.sub(r"\{[^{}/]{1,80}\}", "1", url.strip())
    url = re.sub(r"(?i)^ws(s?)://", r"http\1://", url)
    try:
        if url[:4].lower() == "http":
            url = canonical_url(url)
        u = urlsplit(url)
        host = (u.hostname or "").rstrip(".")
        if not host or "@" in u.netloc or not re.fullmatch(r"[a-z][a-z0-9+.-]{0,20}", u.scheme) or not re.fullmatch(r"[\w.:-]+", host):
            return None
        origin = f"{u.scheme}://{u.netloc}"
        web = u.scheme in ("http", "https", "tcp")
        return url, origin, host, site_of(host) if web else origin
    except ValueError:
        return None


def _text(value, limit: int = 300) -> str:
    return clean(redact(value[:4000]), limit) if isinstance(value, str) else ""


def _map(value) -> dict:
    return value if isinstance(value, dict) else {}


def _list(value) -> list:
    return list(islice(value, MAX_ITEMS)) if isinstance(value, (list, tuple, set)) else []


def _allower(scope):
    """``scope``: None, a Scope, a predicate on URLs, or host rules such as ``*.example.com``."""
    if scope is None:
        return lambda url: True
    if callable(scope):
        return scope
    if hasattr(scope, "allows_host"):
        rules = scope
    else:
        rules = Scope(include=[scope] if isinstance(scope, str) else list(scope), exclude=[], ports=[443])
    return lambda url: rules.allows_host(urlsplit(url).hostname or "")


class _Reader:
    def __init__(self, scope):
        self.allows, self.out, self.left = _allower(scope), {}, MAX_ITEMS
        self.outside, self.unplaced = set(), 0

    def add(self, kind: str, name: str, url, *, title="", severity="info", confidence="tentative", method="GET",
            param="", point="", cwe="", location="", detail=None, key="") -> None:
        at = _address(url)
        if at is None:
            self.unplaced += 1
            return
        url, origin, host, site = at
        if origin.startswith(("http", "tcp")) and not self.allows(url if origin.startswith("http") else f"https://{host}/"):
            self.outside.add(host)
            return
        endpoint = origin + (route_template(url) or "/")
        mark = "\0".join((kind, name, endpoint, method, param, point, location, key))
        fid = {"finding": "F", "signal": "S", "technology": "T"}.get(kind, "U") + "-" + hashlib.sha256(mark.encode("utf-8", "replace")).hexdigest()[:8]
        fact = Fact(fid, kind, name, title or name, severity if severity in SEVERITIES else "info",
                    confidence if confidence in CONFIDENCES else "tentative", url, origin, host, site, endpoint,
                    method, param, point, cwe, location, detail or {})
        old = self.out.get(fid)
        if old is None or fact.rank < old.rank or fact.rank == old.rank and str(fact.detail) < str(old.detail):
            self.out[fid] = fact

    def finding(self, f) -> None:
        if hasattr(f, "check_id"):
            f = {k: getattr(f, k, "") for k in ("check_id", "title", "severity", "confidence", "url", "method", "param", "point", "cwe", "detail")}
        name, detail = f.get("check_id"), {k: v for k, v in _map(f.get("detail")).items() if k != "exchange"}
        if not isinstance(name, str) or not name:
            self.unplaced += 1
            return
        stored = detail.get("stored_url") if name.startswith("upload.") else None
        self.add("finding", clean(name, 120), stored or f.get("url"), title=_text(f.get("title")), severity=f.get("severity"),
                 confidence=f.get("confidence"), method=_text(f.get("method"), 12) or "GET", param=_text(f.get("param"), 80),
                 point=_text(f.get("point"), 40), cwe=_text(f.get("cwe"), 20), detail=detail)
        if stored:
            self.url(f.get("url"))

    def signal(self, s) -> None:
        if hasattr(s, "to_dict"):
            s = {"url": getattr(s, "url", ""), **s.to_dict()}
        kind, detail = s.get("kind"), _map(s.get("detail"))
        url = next((u for u in (s.get("url"), detail.get("url"), detail.get("source"), s.get("location")) if _address(u)), None)
        if not isinstance(kind, str) or not kind or url is None:
            self.unplaced += 1
            return
        sure = s.get("confidence")
        sure = "firm" if isinstance(sure, (int, float)) and not isinstance(sure, bool) and sure >= 0.8 else "tentative"
        if kind == "tech.detected":
            self.technology(url, detail.get("name"), sure)
            return
        self.add("signal", clean(kind, 120), url, title=_text(s.get("title")), severity=s.get("severity"), confidence=sure,
                 location=_text(s.get("location"), 120), detail=detail)
        if kind == "js_endpoints.endpoint":
            self.url(detail.get("resolved_url"), script=url, method=_text(detail.get("method"), 12) or "GET")
        elif kind == "html_forms.csrf-token-missing":
            self.url(detail.get("action"))

    def technology(self, url, name, confidence) -> None:
        if isinstance(name, str) and name:
            at = _address(url)
            self.add("technology", clean(name, 80), at[1] + "/" if at else None, title=f"{clean(name, 80)} detected", confidence=confidence)

    def url(self, url, *, script: str = "", method: str = "GET") -> None:
        if not isinstance(url, str) or _STATIC.search(url.partition("?")[0]):
            return
        self.add("surface", "surface.url", url, title="observed address", method=method,
                 detail={"script": script} if script else {}, key=script)
        if "client_id=" in url and "redirect_uri=" in url:
            query = dict(parse_qsl(urlsplit(url).query)) if _address(url) else {}
            back = _address(query.get("redirect_uri"))
            if back:
                self.add("surface", "surface.oauth-request", url, title="OAuth authorization request", confidence="firm",
                         detail={"registered": back[0], "response_type": _text(query.get("response_type"), 40)}, key=back[0])

    def form(self, form) -> None:
        form = _map(form)
        page = form.get("page")
        if not isinstance(page, str) or _address(page) is None:
            return
        action = form.get("action") if isinstance(form.get("action"), str) else ""
        try:
            action = urljoin(page, action)
        except ValueError:
            return
        fields = [{"name": _text(_map(f).get("name"), 60), "type": _text(_map(f).get("type"), 20).lower()} for f in _list(form.get("fields"))[:100]]
        self.add("surface", "surface.form", page, title="HTML form", confidence="firm", method=_text(form.get("method"), 12).upper() or "GET",
                 location=shown_url(action) if _address(action) else "", detail={"action": action[:2000], "fields": fields}, key=action[:500])

    def surface(self, item, depth: int = 0) -> None:
        """Crawl or fingerprint output, a list of URLs, or any mix of them."""
        self.left -= 1
        if self.left < 0 or depth > MAX_DEPTH or item is None:
            return
        if isinstance(item, str):
            self.url(item)
        elif isinstance(item, Mapping):
            if isinstance(item.get("url"), str):
                self.url(item["url"], method=_text(item.get("method"), 12) or "GET")
            for tech in _list(item.get("technologies")):
                tech = tech if isinstance(tech, dict) else {"name": tech}
                sure = tech.get("confidence", 0.9)
                self.technology(item.get("final_url") or item.get("origin") or item.get("url"), tech.get("name"),
                                "firm" if isinstance(sure, (int, float)) and sure >= 0.8 else "tentative")
            for form in _list(item.get("forms")):
                self.form(form)
            for script in _list(item.get("js_files")):
                script = script if isinstance(script, str) else _map(script).get("url")
                if isinstance(script, str):
                    self.add("surface", "surface.script", script, title="script loaded by the application", confidence="firm")
            for name in ("data", "crawl", "fingerprint", "urls", "requests", "pages", "results"):
                if name in item:
                    self.surface(item[name], depth + 1)
        elif isinstance(item, (list, tuple, set)):
            for x in item:
                if self.left < 0:
                    break
                self.surface(x, depth + 1)
        elif hasattr(item, "to_dict"):
            self.surface(item.to_dict(), depth + 1)
        elif hasattr(item, "url"):
            self.url(item.url, method=_text(getattr(item, "method", "GET"), 12) or "GET")


def split(documents: Iterable) -> tuple:
    """``(findings, signals, surface)`` out of parsed JSON: scan reports, tool results, or bare lists of either."""
    findings, signals, surface, queue = [], [], [], deque((d, 0) for d in documents)
    for _ in range(MAX_ITEMS):
        if not queue:
            break
        doc, depth = queue.popleft()
        if isinstance(doc, list) and depth < 3:
            queue.extendleft((d, depth + 1) for d in reversed(doc[:MAX_ITEMS]))
        elif isinstance(doc, dict) and "check_id" in doc:
            findings.append(doc)
        elif isinstance(doc, dict) and "kind" in doc and ("analyzer" in doc or "confidence" in doc):
            signals.append(doc)
        elif isinstance(doc, dict):
            findings += [f for f in _list(doc.get("findings")) if isinstance(f, dict)]
            signals += [s for s in _list(doc.get("signals")) if isinstance(s, dict)]
            surface.append(doc)
        elif isinstance(doc, str):
            surface.append(doc)
    return findings, signals, surface


def parse(text: str) -> list:
    """Every JSON document in ``text``: one file, several files one after the other, or JSON lines."""
    decoder, out, pos = json.JSONDecoder(), [], 0
    text = text.lstrip("\ufeff")
    while len(out) < MAX_ITEMS:
        pos = re.compile(r"[\s,\ufeff]*").match(text, pos).end()
        if pos >= len(text):
            return out
        try:
            doc, pos = decoder.raw_decode(text, pos)
        except (ValueError, RecursionError) as exc:
            raise ValueError(f"not JSON at character {pos}: {type(exc).__name__}") from None
        out.append(doc)
    return out


def facts(findings=(), signals=(), surface=None, *, scope=None) -> tuple:
    """``(facts, notes)``: everything that could be placed on the surface, duplicates merged, best evidence first."""
    reader, notes = _Reader(scope), []
    for items, read in ((findings, reader.finding), (signals, reader.signal)):
        for n, item in enumerate(items or ()):
            if n >= MAX_ITEMS:
                notes.append(f"input cut at {MAX_ITEMS} entries")
                break
            if isinstance(item, Mapping) or hasattr(item, "check_id") or hasattr(item, "kind"):
                read(item)
    reader.surface(surface)
    if reader.left < 0:
        notes.append(f"surface cut at {MAX_ITEMS} entries")
    for f in list(reader.out.values()):             # an address counts whether a crawl or a finding showed it
        if f.kind in ("finding", "signal") and f.origin.startswith("http"):
            reader.url(f.url, method=f.method)
    if reader.outside:
        notes.append(f"{len(reader.outside)} out-of-scope host(s) left out: " + ", ".join(sorted(reader.outside)[:10]))
    if reader.unplaced:
        notes.append(f"{reader.unplaced} entries without a usable address left out")
    kinds = ("finding", "signal", "technology", "surface")
    out = sorted(reader.out.values(), key=lambda f: (kinds.index(f.kind), f.rank))
    if len(out) > MAX_FACTS:
        notes.append(f"{len(out) - MAX_FACTS} of {len(out)} facts left out (limit {MAX_FACTS}; findings come first)")
    return out[:MAX_FACTS], notes


# ── graph ────────────────────────────────────────────────────────────────────

class Graph:
    """``nodes``: id -> ``{"kind", "label"}``; ``edges``: ``(from, to)`` -> relation; ``place``: fact id -> its path of nodes."""

    def __init__(self, items: Iterable[Fact], limit: int = MAX_NODES):
        self.nodes, self.edges, self.place, self.left_out = {}, {}, {}, 0
        for f in items:
            self._put(f, limit)
        for node in [n for n, v in self.nodes.items() if v["kind"] == "host"]:
            parent = node.partition(".")[2]
            while "." in parent:
                if "host:" + parent in self.nodes:
                    self.edges[("host:" + parent, node)] = "parent domain of"
                    break
                parent = parent.partition(".")[2]

    def _put(self, f: Fact, limit: int) -> None:
        steps = [("host:" + f.host, "host", f.host, ""), (f.origin, "origin", f.origin, "serves")]
        if f.kind != "technology":
            steps.append(("endpoint:" + f.endpoint, "endpoint", f.endpoint[len(f.origin):], "has"))
            if f.param:
                steps.append((f"param:{f.endpoint}:{f.point}:{f.param}", "parameter", f"{f.point or 'parameter'} {f.param}", "takes"))
        if f.name != "surface.url":
            steps.append((f.id, f.kind, f"{f.id} {f.title}", "runs" if f.kind == "technology" else "shows"))
        if len(self.nodes) + sum(s[0] not in self.nodes for s in steps) > limit:
            self.left_out += 1
            return
        for i, (node, kind, label, relation) in enumerate(steps):
            self.nodes.setdefault(node, {"kind": kind, "label": clean(redact(label), 120)})
            if i:
                self.edges.setdefault((steps[i - 1][0], node), relation)
        self.place[f.id] = [s[0] for s in steps]

    def to_dict(self) -> dict:
        return {"nodes": [{"id": k, **v} for k, v in self.nodes.items()],
                "edges": [{"from": a, "to": b, "relation": r} for (a, b), r in self.edges.items()],
                "left_out": self.left_out}


def mermaid_text(text, limit: int = 80) -> str:
    """Target text as a Mermaid label: everything that is not plainly harmless becomes a character code."""
    return "".join(c if c.isascii() and (c.isalnum() or c in " -_./:=,+()'") else f"#{ord(c)};" for c in clean(text, limit))


_SHAPE = {"host": ("([", "])"), "origin": ("[", "]"), "endpoint": ("[", "]"), "parameter": ("(", ")")}


def mermaid(items: Iterable[Fact], goal: str = "", relations=()) -> str:
    """Flowchart of the paths to ``items``; ``relations`` are ``(fact, fact, label)``, ``goal`` what they give together."""
    items = list(items)
    graph = Graph(items, MAX_MERMAID_NODES)
    ids = {node: f"n{i}" for i, node in enumerate(graph.nodes)}
    out = ["flowchart LR"]
    for node, v in graph.nodes.items():
        a, b = _SHAPE.get(v["kind"], ("[[", "]]"))
        out.append(f'  {ids[node]}{a}"{v["kind"]}: {mermaid_text(v["label"])}"{b}')
    out += [f'  {ids[a]} -->|"{mermaid_text(r)}"| {ids[b]}' for (a, b), r in graph.edges.items()]
    last = {f.id: ids[graph.place[f.id][-1]] for f in items if f.id in graph.place}
    for a, b, label in relations:
        if a.id in last and b.id in last:
            out.append(f'  {last[a.id]} -.->|"{mermaid_text(label)}"| {last[b.id]}')
    if goal:
        out.append(f'  goal{{{{"SUGGESTION, not proven: {mermaid_text(goal, 120)}"}}}}')
        out += [f"  {n} ==> goal" for n in dict.fromkeys(last.values())]
    return "\n".join(out)
