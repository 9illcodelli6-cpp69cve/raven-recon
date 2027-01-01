"""Test pages in the operator's own Chrome, Chromium or Edge: what scripts build, and DOM XSS that really runs.

Needs an installed browser (found by itself, or named by ``RAVEN_BROWSER``); see ``raven/active/cdp.py`` for how every
request is kept inside the scope, the budget and the stop button. Requests that may write are blocked unless
``state_changing`` is allowed, and scripts of other hosts are not loaded: the result lists both.

* ``crawl``: the crawler of ``tools/crawl.py`` on rendered pages. Links, forms, the XHR/fetch calls the scripts made,
  calls that were held back because they may write, routes set through the history API or the fragment. Links and
  harmless-looking buttons are clicked (the default action is suppressed, so only script handlers run); nothing that
  reads like log-out, delete, buy, save ... and no button at all while ``state_changing`` is allowed, because then
  nothing would stop what it does.
* ``domxss``: puts a payload into query parameters, the fragment, ``window.name`` and ``document.referrer``. It calls one
  randomly named function with a random token and does nothing else. ``confirmed`` means: the call arrived, arrived
  again with a fresh token, and did not arrive from a control of the same shape without the call parentheses. One more load
  with recording wrappers names the sink where that is possible. Content-Security-Policy and Trusted Types stay in force.
* ``render``: title, final address, console errors, names (never values) of cookies and storage keys, ``message`` listeners.

Page loads: ``crawl`` at most ``max_pages``, each opened again up to 5 times when a click led away from it, ``render`` one, ``domxss`` per URL 1 + 4 for each of
at most 12 parameters, 3 fragment values and 2 groups of other sources, and 3 for each hit. A page load costs its document plus its XHRs
(``cdp.MAX_PAGE_REQUESTS`` at most); scripts and style sheets are fetched once per run.
Limits: shadow DOM content is not read; clicks are synthetic, so handlers that insist on a real user do nothing; DOM XSS
through postMessage, storage, or a fragment changed after loading is not tested; a payload is tried in four forms only.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit

from ...analysis import clean
from ...scope import canonical_url
from ...security.redaction import redact
from ..cdp import Browser, BrowserError, Page
from ..engine import origin_of
from ..http import Req, StopScan, is_credential
from ..model import Finding
from ..session import Param, ToolResult
from .crawl import _BAD_LABEL, _bad_words, _Crawler, _words, dangerous, shape, summary

NAME = "browser"
HELP = "open pages in your installed Chrome/Chromium/Edge: crawl script-built sites, prove DOM XSS, inspect one page"
RISK = "safe"
PARAMS = (
    Param("url", "page to open; repeat for more", kind="list", required=True),
    Param("mode", "crawl | domxss | render (default crawl)", kind="choice", default="crawl", choices=("crawl", "domxss", "render")),
    Param("max_pages", "crawl: pages to open; domxss: URLs to test (default 20, at most 200)", kind="int", default=20),
    Param("clicks", "crawl: clicks per page on links and harmless buttons (default 15, 0 = none)", kind="int", default=15),
    Param("params", "domxss: also test these query parameter names", kind="list"),
    Param("seconds", "longest wait for one page load (default 30)", kind="int", default=30),
    Param("media", "also load images, fonts and media (costs requests)", kind="bool", default=False),
)

MAX_PARAMS, MAX_FRAGMENT_VALUES = 12, 3
MAX_RETURNS = 5                                  # times a page is opened again because a click led away from it
REFERRER = "https://referrer.invalid/?q="        # never contacted; only what document.referrer says

# Words on buttons that are never clicked, on top of the crawler's log-out and delete words.
_ACTIONS = frozenset((
    "save", "submit", "send", "buy", "pay", "order", "purchase", "checkout", "confirm", "accept", "approve", "agree", "create",
    "add", "new", "post", "publish", "update", "apply", "subscribe", "invite", "transfer", "withdraw", "deposit", "install", "upgrade",
    "downgrade", "follow", "like", "vote", "register", "run", "execute", "start", "stop", "generate", "upload", "download", "share",
    "enable", "allow", "grant", "deny", "reject", "ok", "yes", "continue", "book", "reserve", "call", "message", "report", "block",
    "connect", "link", "import", "export", "deploy", "merge", "archive", "move", "rename", "edit", "change", "set", "print",
    "حفظ", "إرسال", "ارسال", "شراء", "دفع", "تأكيد", "موافق", "إضافة", "שמור", "שלח", "קנה", "שלם", "אישור", "הוסף"))

_LIST = """/*raven:clickable*/(() => {
  const all = globalThis.ravenItems = [];
  const text = (v) => String(v || "").slice(0, 200);
  for (const e of document.querySelectorAll("a, button, summary, [role=button], [role=link], [role=tab], [role=menuitem], [onclick]")) {
    if (all.length >= 300) break;
    const box = e.getBoundingClientRect();
    if (box.width && box.height && !e.disabled) all.push(e);
  }
  return all.map((e) => ({
    tag: e.tagName.toLowerCase(), text: text(e.innerText), label: text(e.getAttribute("aria-label") || e.getAttribute("title")),
    href: typeof e.href === "string" ? e.href.slice(0, 4096) : "", form: !!(e.form || e.closest("form")),
    blank: e.getAttribute("target") === "_blank", file: e.hasAttribute("download")}));
})()"""
# Our listener is the last one the click reaches: a plain link is not followed, a script's router still runs.
_CLICK = """/*raven:click*/(() => {
  const e = (globalThis.ravenItems || [])[%d];
  if (!e || !e.isConnected) return false;
  const stop = (event) => event.preventDefault();
  window.addEventListener("click", stop);
  try { e.click(); } finally { window.removeEventListener("click", stop); }
  return true;
})()"""
_CLICK_URL = """/*raven:click-url*/(() => {
  let n = 0;
  for (const e of document.querySelectorAll("a[href], area[href]")) {
    if (n < 5 && /^\\s*javascript:/i.test(e.getAttribute("href")) && e.getAttribute("href").includes(%s)) { n++; e.click(); }
  }
  return n;
})()"""
_RENDER = """/*raven:render*/(() => {
  const names = (get) => { try { return Object.keys(get()).slice(0, 200).map((k) => k.slice(0, 200)); } catch (e) { return []; } };
  const attempt = (get, other) => { try { return get(); } catch (e) { return other; } };
  return {
    title: String(document.title).slice(0, 300), url: String(location.href).slice(0, 4096),
    local: names(() => localStorage), session: names(() => sessionStorage),
    cookies: attempt(() => document.cookie.split(";").map((c) => c.split("=")[0].trim().slice(0, 200)).filter(Boolean).slice(0, 200), []),
    listeners: attempt(() => (getEventListeners(window).message || []).slice(0, 50).map((l) => String(l.listener).slice(0, 4000)), []),
    frames: attempt(() => [...document.querySelectorAll("iframe")].slice(0, 50).map((f) => String(f.src).slice(0, 2048)), [])};
})()"""
# Records which sink receives the token and from where. Used in one extra load, never in the loads that prove the issue.
_HOOK = """(() => {
  const token = %s, seen = [];
  Object.defineProperty(window, %s, {value: () => seen});
  const note = (sink, value) => {
    try {
      if (seen.length < 5 && String(value).includes(token))
        seen.push({sink, stack: String(new Error().stack).split("\\n").slice(3, 9).join("\\n").slice(0, 1500)});
    } catch (e) {}
  };
  const method = (owner, name, sink, pick) => {
    const old = owner && owner[name];
    if (typeof old !== "function") return;
    owner[name] = function (...args) { note(sink, pick(args)); return old.apply(this, args); };
  };
  const setter = (type, name) => {
    const owner = window[type] && window[type].prototype, d = owner && Object.getOwnPropertyDescriptor(owner, name);
    if (!d || !d.set) return;
    Object.defineProperty(owner, name, {...d, set(value) { note(type + "." + name, value); return d.set.call(this, value); }});
  };
  const proto = (type) => window[type] && window[type].prototype;
  for (const [type, name] of [["Element", "innerHTML"], ["Element", "outerHTML"], ["ShadowRoot", "innerHTML"], ["HTMLIFrameElement", "srcdoc"],
      ["HTMLIFrameElement", "src"], ["HTMLScriptElement", "src"], ["HTMLScriptElement", "text"], ["HTMLAnchorElement", "href"]]) setter(type, name);
  method(proto("Element"), "insertAdjacentHTML", "insertAdjacentHTML", (a) => a[1]);
  method(proto("Element"), "setAttribute", "setAttribute", (a) => a[1]);
  method(proto("Document"), "write", "document.write", (a) => a.join(""));
  method(proto("Document"), "writeln", "document.writeln", (a) => a.join(""));
  method(proto("Range"), "createContextualFragment", "createContextualFragment", (a) => a[0]);
  method(window, "setTimeout", "setTimeout(string)", (a) => typeof a[0] === "string" ? a[0] : "");
  method(window, "setInterval", "setInterval(string)", (a) => typeof a[0] === "string" ? a[0] : "");
  method(window, "open", "window.open", (a) => a[0]);
})();"""


def _strings(value: Any, limit: int = 4096) -> list:
    return [v[:limit] for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _bare(url: str) -> str:
    return url.split("#", 1)[0]


# ── crawl ────────────────────────────────────────────────────────────────────

def harmless(item: dict, *, buttons: bool = True) -> bool:
    """May this element be clicked? ``item`` is a row of ``_LIST``."""
    labels = [" ".join(str(item.get(k) or "").split()) for k in ("text", "label")]
    words = [_words(label) for label in labels]
    if item.get("file") or any(_bad_words(w) for w in words) or any(len(label) <= 60 and _BAD_LABEL.search(label) for label in labels):
        return False
    href = str(item.get("href") or "")
    if item.get("tag") == "a" and re.match(r"https?://", href, re.I):
        return not dangerous(href)
    if href:
        return False                                # mailto:, tel:, app links; javascript: code is read by the crawler
    return buttons and not item.get("form") and any(words) and not any(_ACTIONS & set(w) for w in words)


class _BrowserCrawler(_Crawler):
    """The plain crawler's queue, traps and filters, with rendered pages in place of responses."""

    def __init__(self, session, browser: Browser, max_pages: int, max_depth: int, clicks: int, seconds: float):
        super().__init__(session, max_pages, max_depth, False, False, False)
        self.browser, self.clicks, self.seconds = browser, clicks, seconds
        self.page: Optional[Page] = None
        self.clicked: set = set()
        self.read_at: dict = {}             # digest of rendered markup -> where it was first seen
        self.routes: dict = {}
        self.calls: dict = {}               # (method, URL) -> row: what the scripts asked for
        self.streams: dict = {}
        self.errors: list = []

    def visit(self, url: str) -> None:
        depth, sh = self.depth[url], shape(url)
        self.visited[url] = False
        self.done_shapes[sh] += 1
        self.siblings[sh[0].rpartition("/")[0]] += 1
        self.tried_params |= {k for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)}
        row = {"url": url, "status": 0, "content_type": "", "bytes": 0, "depth": depth, "title": ""}
        self.res.pages.append(row)
        try:
            self.look(url, depth, row)
            self.failures[origin_of(url)] = 0
        except BrowserError as exc:
            row["error"] = clean(exc, 200)
            self.failures[origin_of(url)] += 1
            if self.page:
                self.collect(self.page, depth)
                self.page.close()
                self.page = None
            if self.browser.conn.closed:
                raise StopScan(f"the browser is gone: {self.browser.conn.closed}") from None
        if len(self.res.pages) % 10 == 0:
            self.session.log(f"browser: {len(self.res.pages)} pages, {len(self.heap)} queued")

    def look(self, url: str, depth: int, row: dict) -> None:
        self.page = page = self.page or self.browser.page()
        error = page.goto(url, self.seconds)
        resp = page.document
        if resp is not None:
            row.update(status=resp.status, content_type=resp.content_type, bytes=len(resp.body))
        if page.busy:
            row["busy"] = True                      # the network never became idle: later requests are missing
        if error:
            raise BrowserError(error)
        final = _bare(page.url)
        if final != url:
            row["final"] = clean(final, 2000)
            self.offer(final, url, depth)
        if resp is None or resp.status in (404, 405, 410):
            return self.collect(page, depth)
        first = self.read(page, depth)
        row["title"] = clean(first[1], 200)
        if first[0]:
            self.visited[url] = True
        else:                                       # a catch-all page, or a view that a click already showed
            row["duplicate"] = True
            self.visited[url] = first[2] == final or bool(urlsplit(url).query)
        if first[0] and self.clicks:
            self.explore(page, depth)
        return self.collect(page, depth)

    def read(self, page: Page, depth: int) -> tuple:
        """Read the document as it is now: ``(new, title, where this markup was first seen)``."""
        base = _bare(page.url)
        if not self.client.allows(base):
            return False, "", ""
        html = page.html()
        digest = hashlib.sha256((origin_of(base) + html).encode("utf-8", "replace")).digest()
        if digest in self.read_at:
            return False, "", self.read_at[digest]
        self.read_at[digest] = base
        return True, self.read_html(html, base, depth), base

    def explore(self, page: Page, depth: int) -> None:
        """Click what was not clicked before, one element at a time. When a click led to another view, its elements
        come first; then the page is opened again for the ones left behind."""
        start, document, returns, left = page.url, page.document, 0, set()
        clicks = 0
        while clicks < self.clicks:
            items = page.eval(_LIST) if page.document is document else []
            choice = None
            for i, item in enumerate(items if isinstance(items, list) else []):
                if not isinstance(item, dict):
                    continue
                key = (origin_of(_bare(page.url)), str(item.get("tag")), str(item.get("text"))[:80], str(item.get("label"))[:80], str(item.get("href")))
                href = str(item.get("href") or "")
                if key in self.clicked or item.get("blank") or not harmless(item, buttons=not self.session.allows_risk("state_changing")) \
                        or re.match(r"https?://", href, re.I) and not self.client.allows(_bare(href)):
                    continue
                left.add(key)
                if choice is None:
                    choice = i
                    self.clicked.add(key)
            if choice is None:
                if page.url == start and page.document is document or returns >= MAX_RETURNS or not left - self.clicked:
                    return
                returns += 1
                self.collect(page, depth)
                if page.goto(start, self.seconds):
                    return
                document = page.document
                continue
            clicks += 1
            before = page.url
            page.eval(_CLICK % choice)
            page.settle()
            if page.url != before or page.document is not document:
                self.read(page, depth + 1)

    def collect(self, page: Page, depth: int) -> None:
        """Requests, routes and held calls of the page load that just ended."""
        here = _bare(page.url)
        for seen in list(page.requests):
            req, kind = seen["request"], seen["type"]
            if kind in ("XHR", "Fetch") or kind == "Document" and req.state_changing:
                self.call(req, seen["status"], seen["page"])
        for req in list(page.held):
            self.call(req, 0, here)
        for raw in list(page.routes) + list(page.windows):
            if len(self.routes) < 2000 and self.client.allows(_bare(raw)):
                self.routes[clean(raw, 2000)] = True
            self.offer(raw, here or raw, depth + 1)
        for raw in list(page.streams):
            if len(self.streams) < 500:
                self.streams[clean(raw, 2000)] = True
        for text in page.console:
            if len(self.errors) < 200 and text not in self.errors:
                self.errors.append(text)
        for items in (page.routes, page.windows, page.streams, page.held, page.console):
            items.clear()

    def call(self, req: Req, status: int, page: str) -> None:
        target = self.resolve(req.url, req.url)
        key = (req.method, target)
        if not target or key in self.calls or len(self.calls) >= 2000:
            return
        self.calls[key] = {"method": req.method, "url": target, "status": status or None, "page": clean(_bare(page), 2000),
                           "content_type": req.content_type, "body": redact(req.body[:2000])}
        kept = tuple((k, v) for k, v in req.headers if not is_credential(k) and (k == "content-type" or k.startswith("x-")))
        plain = Req(target, req.method, kept, req.body)
        if req.state_changing:
            self.offer_call(req.method, target, req=plain)
        elif not dangerous(target) and len(self.unsent) < 1000:
            self.unsent.append(plain)


def _crawl(session, browser: Browser, urls: list, params: dict) -> ToolResult:
    crawler = _BrowserCrawler(session, browser, params["max_pages"], 4, params["clicks"], params["seconds"])
    res = crawler.run(urls)
    if crawler.page and crawler.page.alive:
        crawler.page.close()
    data = {**res.to_dict(), "calls": list(crawler.calls.values()), "routes": list(crawler.routes),
            "streams": list(crawler.streams), "console_errors": crawler.errors}
    held = [c for c in crawler.calls.values() if c["status"] is None]
    lines = [*summary(res), f"{len(crawler.calls)} calls made by scripts, {len(held)} of them held back or unanswered, {len(crawler.routes)} script routes"]
    lines += [f"  {c['method']} {c['url']}" + (f"  {c['status']}" if c["status"] else "  not sent") for c in list(crawler.calls.values())[:40]]
    if crawler.streams:
        lines.append("WebSocket and event streams (not connected): " + ", ".join(list(crawler.streams)[:10]))
    return ToolResult(data=data, lines=lines, urls=res.urls)


# ── DOM XSS ──────────────────────────────────────────────────────────────────

FORMS = (                                   # {c} is the call; together they fit markup, attributes, URLs, code and strings in code
    ("markup", "\"'><img src=x:x onerror={c}>"),
    ("url or code", "javascript:{c}"),
    ("string in code (')", "'-{c}-'"),
    ("string in code (\")", '"-{c}-"'),
)
_PAIR = re.compile(r"(?:^|[?&])([\w.\[\]-]{1,80})=([^&?]*)")


@dataclass
class _Load:
    calls: dict = field(default_factory=dict)       # token -> origin of the script that called
    clicked: bool = False
    body: str = ""
    error: str = ""
    sinks: list = field(default_factory=list)


class DomXss:
    """Sources are ``(kind, name)``: ``("query", "q")``, ``("fragment", "")``, ``("window.name", "")`` ..."""

    def __init__(self, session, browser: Browser, seconds: float):
        self.session, self.browser, self.seconds = session, browser, seconds
        self.function = "rv" + secrets.token_hex(5)     # unknown to the page before it is used
        self.findings: list = []
        self.rows: list = []
        self.loads = 0

    def payload(self, template: str, token: str, inert: bool = False) -> str:
        """``inert``: the same text, but the function is looked up with the token instead of called."""
        return template.format(c=f"{self.function}['{token}']" if inert else f"{self.function}('{token}')")

    @staticmethod
    def groups(url: str, extra=()) -> list:
        """Sources tested together in one page load. Query parameters change what the server answers: one at a time."""
        u = urlsplit(url)
        names = list(dict.fromkeys([k for k, _ in parse_qsl(u.query, keep_blank_values=True)] + list(extra)))[:MAX_PARAMS]
        out = [[("window.name", ""), ("referrer", "")]]
        if u.fragment:                              # a route in the fragment decides which code runs: keep it there
            keys = list(dict.fromkeys(m[1] for m in _PAIR.finditer(u.fragment)))[:MAX_FRAGMENT_VALUES]
            out += [[("fragment", "")], *([("fragment", k)] for k in keys)]
        else:
            out[0].append(("fragment", ""))
        return out + [[("query", n)] for n in names]

    @staticmethod
    def address(url: str, values: dict) -> str:
        """``url`` with the payloads that go into it."""
        u = urlsplit(url)
        pairs, fragment = parse_qsl(u.query, keep_blank_values=True), u.fragment
        for (kind, name), text in values.items():
            if kind == "query":
                pairs = [(k, text if k == name else v) for k, v in pairs] + ([] if any(k == name for k, _ in pairs) else [(name, text)])
            elif kind == "fragment" and name:
                fragment = _PAIR.sub(lambda m: m[0][:len(m[0]) - len(m[2])] + text if m[1] == name else m[0], fragment)
            elif kind == "fragment":
                fragment = text
        # ":()'" stay: a page that reads location.search without decoding gets what a browser would give it.
        query = "&".join(f"{quote(k, safe='-._~[]')}={quote(v, safe='-._~:()' + chr(39))}" for k, v in pairs)
        return urlunsplit((u.scheme, u.netloc, u.path, query if any(k[0] == "query" for k in values) else u.query, fragment))

    def load(self, url: str, values: dict, tokens: list, *, hook: bool = False) -> _Load:
        """One page load in a new tab with empty storage."""
        out, store = _Load(), "rv" + secrets.token_hex(5)
        self.loads += 1
        with self.browser.page() as page:
            def called() -> dict:
                return {text: origin for name, text, origin in list(page.calls) if text in tokens}
            page.bind(self.function)
            if ("window.name", "") in values:       # what a page opened with window.open(url, name) starts with
                page.before_load(f"window.name = {json.dumps(values['window.name', ''])};")
            if hook:
                page.before_load(_HOOK % (json.dumps(tokens[0]), json.dumps(store)))
            referrer = values.get(("referrer", ""))
            out.error = page.goto(self.address(url, values), self.seconds, REFERRER + quote(referrer, safe="") if referrer else "",
                                  until=lambda: bool(tokens) and len(called()) == len(tokens))
            for token in tokens if page.document is not None else ():
                if token not in called() and page.eval(_CLICK_URL % json.dumps(token), isolated=False):
                    if page.settle(until=lambda t=token: t in called(), seconds=3) and token in called():
                        out.clicked = True
            out.calls = called()
            out.body = page.document.body if page.document is not None else ""
            if hook:
                try:
                    rows = page.eval(f"/*raven:sinks*/window[{json.dumps(store)}] ? window[{json.dumps(store)}]() : []", isolated=False)
                except BrowserError:
                    rows = []
                out.sinks = [{"sink": clean(r.get("sink"), 80), "stack": clean(redact(str(r.get("stack") or "")), 1000)}
                             for r in (rows if isinstance(rows, list) else [])[:5] if isinstance(r, dict)]
        return out

    def attempt(self, *args, **kw) -> _Load:
        """``load``; a page that hangs or crashes counts as "nothing happened", a dead browser ends the run."""
        try:
            return self.load(*args, **kw)
        except BrowserError as exc:
            if self.browser.conn.closed:
                raise StopScan(f"the browser is gone: {self.browser.conn.closed}") from None
            return _Load(error=clean(exc, 200))

    def run(self, url: str, extra=()) -> None:
        groups = self.groups(url, extra)
        row = {"url": url, "sources": [": ".join(filter(None, s)) for g in groups for s in g], "hits": 0, "unproven": [], "errors": []}
        self.rows.append(row)
        plain = self.attempt(url, {}, [])
        if plain.error:
            row["errors"].append(plain.error)
            return
        found: set = set()
        for form, template in FORMS:
            for group in groups:
                tokens = {source: "r" + secrets.token_hex(6) for source in group if source not in found}
                if not tokens:
                    continue
                got = self.attempt(url, {s: self.payload(template, t) for s, t in tokens.items()}, list(tokens.values()))
                if got.error and len(row["errors"]) < 20:
                    row["errors"].append(f"{form}, {group[0][0]} {group[0][1]}: {got.error}".strip())
                for source, token in tokens.items():
                    if token not in got.calls:
                        continue
                    finding = self.confirm(url, source, form, template, got)
                    if finding:
                        found.add(source)
                        row["hits"] += 1
                        self.findings.append(finding)
                    else:
                        row["unproven"].append(f"{source[0]} {source[1]}".strip() + f": {form}")

    def confirm(self, url: str, source: tuple, form: str, template: str, first: _Load) -> Optional[Finding]:
        """Control, repetition, then the load that looks for the sink."""
        inert, again, last = ("r" + secrets.token_hex(6) for _ in range(3))
        if inert in self.attempt(url, {source: self.payload(template, inert, inert=True)}, [inert]).calls:
            return None                             # the page calls whatever it finds: no proof
        second = self.attempt(url, {source: self.payload(template, again)}, [again])
        if again not in second.calls:
            return None
        traced = self.attempt(url, {source: self.payload(template, last)}, [last], hook=True)
        kind, name = source
        text, origin = self.payload(template, again), second.calls[again]
        reflected = kind == "query" and text.lstrip("\"'") in second.body
        manual = template.format(c="alert(document.domain)")
        opened = self.address(url, {source: manual})
        how = {"window.name": f"another page opens it with window.open(url, {json.dumps(manual)})",
               "referrer": "a page with referrer policy unsafe-url and the payload in its own address links to it",
               }.get(kind, "open the address")
        foreign = not origin or not self.session.client.allows(origin + "/")
        needs_click = first.clicked or second.clicked
        sink = traced.sinks[0] if traced.sinks else {}
        where = f"{kind} {name}".strip()
        evidence = [f"{self.browser.version or 'the browser'} ran the payload from {where}: a function named for this run was called with the "
                    "token of this probe, again with a fresh token, and not by a control of the same shape without the call"]
        if needs_click:
            evidence.append("the script runs when the link is clicked")
        if foreign:
            evidence.append("it ran in a frame with an opaque origin (sandboxed), not in the site's origin")
        evidence.append(f"sink: {sink['sink']}" if sink else "sink not identified (eval, script text or an address)")
        return Finding(
            check_id="browser.reflected_xss" if reflected else "browser.domxss",
            title="Cross-site scripting executed in a real browser (reflected by the server)" if reflected else
                  "DOM-based cross-site scripting executed in a real browser",
            severity="low" if foreign else "medium" if needs_click else "high", confidence="confirmed", url=_bare(url),
            evidence="; ".join(evidence), param=name, point=kind, cwe="CWE-79",
            request=Req(_bare(self.address(url, {source: text}))) if kind == "query" else None,
            description=f"By hand: {how}. Address: {opened}",
            remediation="Write untrusted values with textContent, or sanitise them; allow only http(s) addresses; never pass them to eval or "
                        "timers as text. Enforce a Content-Security-Policy without 'unsafe-inline' and Trusted Types as a second barrier.",
            references=("https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html",),
            detail={"source": kind, "name": name, "form": form, "payload": manual, "address": opened, "origin": clean(origin, 300),
                    "needs_click": needs_click, "sinks": traced.sinks, "browser": self.browser.version})


def _domxss(session, browser: Browser, urls: list, params: dict) -> ToolResult:
    test = DomXss(session, browser, params["seconds"])

    def result() -> ToolResult:
        lines = [f"{len(test.rows)} URLs tested in {test.loads} page loads, {len(test.findings)} sources run a script"]
        for row in test.rows:
            lines.append(f"{row['url']}: {len(row['sources'])} sources, {row['hits']} hits"
                         + (f"; could not be proven: {', '.join(row['unproven'])}" if row["unproven"] else "")
                         + (f"; {len(row['errors'])} loads failed: {row['errors'][0]}" if row["errors"] else ""))
        return ToolResult(data={"pages": test.rows, "loads": test.loads}, lines=lines, findings=list(test.findings))
    session.partial = lambda: _with_traffic(result(), browser)
    for url in urls[:params["max_pages"]]:
        session.log(f"browser: testing {_bare(url)}")
        test.run(url, params["params"])
    out = result()
    if len(urls) > params["max_pages"]:
        out.lines.append(f"{len(urls) - params['max_pages']} URLs not tested (max_pages)")
    return out


# ── one page ─────────────────────────────────────────────────────────────────

def _render(session, browser: Browser, urls: list, params: dict) -> ToolResult:
    url = urls[0]
    with browser.page() as page:
        error = page.goto(url, params["seconds"])
        resp = page.document
        seen = {}
        if not error:
            try:
                seen = page.eval(_RENDER, isolated=False)
            except BrowserError as exc:
                error = clean(exc, 200)
        seen = seen if isinstance(seen, dict) else {}
        listeners = [{"checks_origin": bool(re.search(r"\borigin\b", code)), "code": clean(redact(" ".join(code.split())), 400)}
                     for code in _strings(seen.get("listeners"))]
        data = {
            "url": url, "final_url": clean(seen.get("url") or page.url, 4096), "status": resp.status if resp else 0, "error": error,
            "busy": page.busy, "title": clean(seen.get("title") or "", 300), "console_errors": list(page.console),
            "local_storage": [clean(redact(k), 200) for k in _strings(seen.get("local"))],
            "session_storage": [clean(redact(k), 200) for k in _strings(seen.get("session"))],
            "cookies": [clean(redact(k), 200) for k in _strings(seen.get("cookies"))],
            "message_listeners": listeners, "frames": [clean(f, 2048) for f in _strings(seen.get("frames"))],
            "requests": [{"method": r["request"].method, "url": clean(r["request"].url, 2000), "type": r["type"], "status": r["status"]}
                         for r in list(page.requests)[:300]],
            "held": [r.to_dict() for r in list(page.held)[:100]], "streams": [clean(s, 2000) for s in page.streams],
        }
    lines = [f"{data['final_url'] or url}  {data['status']}  {data['title']}".rstrip()]
    if error:
        lines.append(f"error: {error}")
    for label, key in (("console errors", "console_errors"), ("localStorage keys", "local_storage"), ("sessionStorage keys", "session_storage"),
                       ("cookies readable by scripts", "cookies"), ("frames", "frames"), ("streams (not connected)", "streams")):
        if data[key]:
            lines.append(f"{label}: " + ", ".join(data[key][:20]))
    for row in listeners:
        lines.append(("message listener: " if row["checks_origin"] else "message listener without a visible origin check (read it by hand): ") + row["code"][:200])
    if len(urls) > 1:
        lines.append(f"render opens one page: {len(urls) - 1} more URLs were ignored")
    same = [data["final_url"]] if session.client.allows(_bare(data["final_url"])) else []
    return ToolResult(data=data, lines=lines, urls=list(dict.fromkeys([*map(_bare, same), *(r["url"] for r in data["requests"])])))


# ── entry ────────────────────────────────────────────────────────────────────

_REASONS = (
    ("third_party_script", "third-party scripts not loaded (parts of the page may not work)"),
    ("out_of_scope", "other hosts not contacted"), ("state_changing", "held back, may write (--allow state-changing sends them)"),
    ("destructive", "not requested, looks destructive"), ("service_worker", "service workers not started"),
    ("cut_body", "larger than the body limit, cut (the script will not run)"), ("unreadable_body", "answers that could not be unpacked"),
    ("no_answer", "no answer"), ("refused_by_sender", "refused by the scoped sender"), ("page_limit", "over the request limit of a page"),
    ("body", "request bodies that cannot be sent"),
)


def _with_traffic(result: ToolResult, browser: Browser) -> ToolResult:
    """Add what the browser was not allowed to do: the operator must know why a page looks broken."""
    traffic = browser.traffic()
    result.data = {**(result.data or {}), "traffic": traffic}
    for reason, label in _REASONS:
        seen = traffic["blocked"].get(reason)
        if seen:
            result.lines.append(f"{label}: " + ", ".join(list(seen)[:10]) + (f" ... ({len(seen)})" if len(seen) > 10 else ""))
    if traffic["refused_by_second_layer"]:
        result.lines.append("refused by the local dead-end proxy (WebSockets, the browser's own services): "
                            + ", ".join(list(traffic["refused_by_second_layer"])[:10]))
    result.lines += [f"note: {n}" for n in traffic["notes"]]
    return result


def run(session, params: dict) -> ToolResult:
    params = {**params, "max_pages": min(max(1, params["max_pages"]), 200), "clicks": min(max(0, params["clicks"]), 200),
              "seconds": min(max(1, params["seconds"]), 300)}
    urls, skipped = [], []
    for raw in params["url"]:
        try:
            url = canonical_url(_bare(raw))
        except ValueError as exc:
            skipped.append(f"{clean(raw, 200)}: {exc}")
            continue
        fragment = re.sub(r"[\x00-\x20\x7f]", "", urlsplit(raw).fragment)
        if session.client.allows(url):
            urls.append(url + (f"#{fragment}" if fragment else ""))
        else:
            skipped.append(f"{clean(url, 200)}: outside the engagement scope")
    urls = list(dict.fromkeys(urls))
    if not urls:
        raise ValueError("no in-scope URL: " + "; ".join(skipped[:5]))
    with Browser(session, refuse=dangerous, named=map(_bare, urls), media=params["media"]) as browser:
        mode = {"crawl": _crawl, "domxss": _domxss, "render": _render}[params["mode"]]
        result = mode(session, browser, urls, params)
    result = _with_traffic(result, browser)
    result.lines += [f"not opened: {s}" for s in skipped]
    return result
