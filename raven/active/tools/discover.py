"""Find files, directories and API routes by asking for likely names.

Every server has its own way of saying "no such page", so the tool first learns it from random
names and reports only what answers differently. Models: ffuf (``-ac``), feroxbuster, gobuster and,
for API routes, kiterunner.

How it decides
--------------
* "Not found" is learned per directory and per kind of name (plain word, each extension, dotfile,
  name with trailing slash), only when a non-404 answer makes it necessary. Status, content type,
  redirect target and the stable lines of the page are kept as a template in which the requested
  name is a placeholder, so a page or redirect that repeats the path (and changes size with it) is
  still recognised.
* When many results in one directory look alike the random names are asked again. If they now look
  like the results, those results are dropped; after three such rounds the directory is left.
* Every result (the first 80) gets one control request: the same name plus random letters. If that
  looks the same, either every name does by now and the result is dropped, or it is kept and marked
  ``prefix_rule``: the server matches the start of the name. A 403 gets a second control, the same
  name inside a directory that does not exist: refused there too, it is a firewall rule on the name
  (``name_rule``), not a sign of a file.
* Names that differ only in upper/lower case and get the same page are listed once.
* API mode also reads "method not allowed", "sign in first", "bad input" and a *different* 404 as
  signs of a route, then, after all names, sends OPTIONS to those that GET did not find. Only GET, HEAD and OPTIONS
  are ever sent. Names that suggest an action (logout, delete ...) are skipped and listed.
* Archives and database dumps are checked with HEAD, so their content is never downloaded.

Cost: at most ``max_requests`` (default 1500) and never more than the session budget; typically one
request per name, 2-3 per learned kind of name, 1 or 2 per result, one request at a time.
Results are data, not findings. A page that is byte-for-byte the "not found" page is not seen.
"""
from __future__ import annotations

import json
import re
import secrets
from collections import Counter, deque
from dataclasses import dataclass, field
from functools import cached_property
from typing import Optional
from urllib.parse import quote, urljoin, urlsplit

from ...analysis import clean
from ...analyzers.robots_sitemap import parse_robots
from ...analyzers.wordlist_builder import WordSource, api_resource_wordlist, collect_words
from ...security.redaction import redact
from .. import wordlists
from ..compare import lines as _lines, normalise
from ..http import Req, Resp
from ..session import Param, ToolResult
from .crawl import acts

NAME = "discover"
HELP = "find files, directories and API routes, filtering the target's own 'not found' answers"
PARAMS = (
    Param("url", "Directory (or API root) to start from", required=True),
    Param("wordlist", "Names to try, one per line (default: RAVEN's built-in list)", kind="text", file=True),
    Param("extensions", 'Extensions to add to each name, e.g. "php,bak"', default=""),
    Param("depth", "Directory levels: 1 = only the given one, 2 = also directories found in it (max 5)",
          kind="int", default=1),
    Param("api", "API-route mode", kind="bool", default=False),
    Param("use_page_words", "Also try words from the target's own pages, scripts and robots.txt",
          kind="bool", default=True),
    Param("max_requests", "Upper limit of requests for this run", kind="int", default=1500),
)

MAX_WORDS = 50_000
MAX_LEARNED = 150
MAX_LEARN_PAGES = 12
MAX_ROBOTS = 40
MAX_CONTROLS = 80
ALIKE = 8                       # alike results in one directory before random names are asked again
ALIKE_END = 3                   # the same, once the directory is finished
MAX_STRIKES = 3
MAX_SILENT = 10                 # consecutive requests without an answer
MAX_THROTTLED = 5

NOT_FOUND = (404, 410)
HEAD_ONLY = frozenset("zip tar gz tgz bz2 xz 7z rar war jar sql db sqlite sqlite3 mdb dump dmp".split())
LEFTOVER = frozenset("bak old orig save swp tmp copy".split())
_ACTION = re.compile(
    r"(?:^|[^a-z])(?:log-?out|log-?off|sign-?out|delete|remove|destroy|drop|purge|truncate|wipe|flush|kill|"
    r"shutdown|restart|reboot|terminate|uninstall|deactivate|disable|revoke|cancel|unsubscribe|cron)(?![a-z])")
_SAFE = "/%:@!$&'()*+,;=-._~"
MARKS = "\1\2\3\4"            # placeholders for the requested path in a learned page
_LETTERS = "ghijkmnpqrtuvwxyz"   # no a-f: a random name must not look like a hex id


class _Done(Exception):
    """The run ends here, with what was found so far."""


def _rand(n: int) -> str:
    return "".join(secrets.choice(_LETTERS) for _ in range(n))


# ── what "not found" looks like ──────────────────────────────────────────────

def _forms(path: str) -> list:
    """(placeholder, spelling) pairs in which a page may repeat the requested path."""
    low = path.lower()
    name = low.rstrip("/").rsplit("/", 1)[-1]
    return [("\1", quote(low, safe="").lower()), ("\2", low), ("\3", low.strip("/")), ("\4", name)][
        :3 if name == low.strip("/") else 4]


def _template(text: str, path: str) -> str:
    for mark, form in _forms(path):
        if form:
            text = text.replace(form, mark)
    return text


def _fill(template: str, path: str) -> str:
    for mark, form in _forms(path):
        template = template.replace(mark, form)
    return template


def _target(url: str, location: str) -> tuple:
    """(origin, path) a redirect leads to, lower case; empty strings when it cannot be read."""
    try:
        u = urlsplit(urljoin(url, location))
    except ValueError:
        return "", ""
    return f"{u.scheme}://{u.netloc}".lower(), u.path.lower()


@dataclass
class Page:
    """One answer together with the path that was asked for."""

    resp: Resp
    path: str
    method: str = "GET"

    @cached_property
    def lines(self) -> set:
        return set(_lines(normalise(self.resp.body).lower()))

    @cached_property
    def templates(self) -> set:
        return {_template(ln, self.path) for ln in self.lines}

    @cached_property
    def location(self) -> str:
        return self.resp.header("location").lower()

    @property
    def size(self) -> int:
        if self.method != "HEAD":
            return len(self.resp.body)
        raw = self.resp.header("content-length")
        return int(raw) if raw.isdigit() else -1

    @property
    def kind(self) -> tuple:
        r = self.resp
        allow = r.header("allow").replace(" ", "").upper() if self.method == "OPTIONS" or r.status == 405 else ""
        return self.method, r.status, r.content_type, allow


class Pattern:
    """One way the server answers names that do not exist, learned from ``add``-ed samples."""

    def __init__(self, page: Page):
        self.kind = page.kind
        self.method, self.status, self.content_type, self.allow = page.kind
        self.location = _template(page.location, page.path)
        self._set_stable(page.templates)
        self.extra = 0                                  # most lines a sample had beyond ``stable``
        self.sizes = [(len(page.path), page.size)]
        body = page.resp.body.lower()
        self.echo = max((body.count(f) for _, f in _forms(page.path)[2:] if f), default=0)

    def _set_stable(self, lines: set) -> None:
        self.stable = lines
        self.fixed = {ln for ln in lines if not any(mark in ln for mark in MARKS)}

    def _size_fits(self, page: Page) -> bool:
        """Size compared after taking out the part that grows with the path."""
        k = self.echo
        (n1, s1), (n2, s2) = self.sizes[0], self.sizes[-1]
        if self.method == "HEAD" and n1 != n2 and (s1 - s2) % (n1 - n2) == 0:
            k = min(max((s1 - s2) // (n1 - n2), 0), 20)
        base = [s - k * n for n, s in self.sizes]
        slack = max(max(base) - min(base), 2, min(max(base) // 50, 200))
        return min(base) - slack <= page.size - k * len(page.path) <= max(base) + slack

    def matches(self, page: Page) -> bool:
        if page.kind != self.kind:
            return False
        want = _fill(self.location, page.path)
        # A target without "?" may have been learned from redirects whose query is random.
        if page.location != want and not (want and "?" not in want and page.location.split("?")[0] == want):
            return False
        if 300 <= self.status < 400:
            return True
        if self.method == "HEAD":
            return self._size_fits(page)
        lines = self.lines_for(page.path)
        if not self.extra:
            return page.lines == lines
        return self.shares(page, 0.97) and len(page.lines - lines) <= self.extra * 2 + 3 and \
            (len(lines) > 3 or self._size_fits(page))

    def lines_for(self, path: str) -> set:
        return self.fixed | {_fill(t, path) for t in self.stable - self.fixed}

    def shares(self, page: Page, part: float) -> bool:
        """Is at least ``part`` of the learned page present in this one?"""
        lines = self.lines_for(page.path)
        return page.kind == self.kind and len(lines & page.lines) >= part * len(lines)

    def rare_variation(self, page: Page, again: Page) -> bool:
        """True when ``page`` differs from this pattern only by what a second look did not show."""
        steady = page.lines & again.lines
        return (self.matches(again) or (self.shares(again, 0.97) and steady <= self.lines_for(page.path))) \
            and self.add(page)

    def add(self, page: Page) -> bool:
        """Merge another sample of the same page; False when it is a different page."""
        if page.kind != self.kind:
            return False
        where = _template(page.location, page.path)
        if where != self.location:
            if not where or where.split("?")[0] != self.location.split("?")[0]:
                return False
            self.location = where.split("?")[0]
        if self.stable != page.templates:
            common = self.stable & page.templates
            small = len(self.stable) <= 3 and self._size_fits(page)
            if len(common) < 0.5 * len(self.stable) and not small and not where:
                return False
            self.extra = max(self.extra + len(self.stable - common), len(page.templates - common))
            self._set_stable(common)
        self.sizes.append((len(page.path), page.size))
        return True

    def describe(self) -> dict:
        return {"method": self.method, "status": self.status, "content_type": self.content_type,
                "size": self.sizes[-1][1], "redirect": clean(redact(_fill(self.location, "/<name>")), 200),
                "varies": bool(self.extra)}


def shape_of(path: str) -> str:
    """Kind of name; servers often treat these differently."""
    if path.endswith("/"):
        return "slash"
    name = path.rsplit("/", 1)[-1]
    if name.startswith("."):
        return "dot"
    return "ext:" + name.rsplit(".", 1)[1].lower() if "." in name else "word"


def random_name(shape: str, n: int) -> str:
    name = _rand(n)
    return {"slash": name + "/", "dot": "." + name, "word": name}.get(shape) or f"{name}.{shape[4:]}"


def control_path(path: str) -> str:
    """Same start of the name and same extension, but certainly not an existing entry."""
    parent, slash, name = path.rstrip("/").rpartition("/")
    stem, dot, ext = name.rpartition(".")
    name = f"{stem}{_rand(5)}.{ext}" if stem and dot else name + _rand(5)
    return parent + slash + name + ("/" if path.endswith("/") else "")


# ── words ────────────────────────────────────────────────────────────────────

def parse_words(text: str) -> list:
    """Entries of an operator's word list: comments, queries, full URLs and ``..`` are dropped."""
    out = {}
    for line in text.splitlines():
        word = line.strip().split("?")[0].lstrip("/")
        if not word or word.startswith("#") or "#" in word or "\\" in word or "//" in word or len(word) > 200 \
                or any(c.isspace() or not c.isprintable() for c in word) or ".." in word.split("/"):
            continue
        out[word] = None
        if len(out) >= MAX_WORDS:
            break
    return list(out)


def parse_extensions(text: str) -> list:
    exts = [e.strip().lstrip(".").lower() for e in re.split(r"[,\s]+", text or "")]
    bad = [e for e in exts if e and not re.fullmatch(r"[a-z0-9]{1,10}(?:\.[a-z0-9]{1,10})?~?|~", e)]
    if bad:
        raise ValueError("invalid extension: " + clean(", ".join(bad), 100))
    return list(dict.fromkeys(e for e in exts if e))[:12]


def expand(words, extensions) -> list:
    """Bare names first, then each name with each extension. Files only get leftover extensions."""
    out = dict.fromkeys(words)
    for word in words:
        name = word.rsplit("/", 1)[-1]
        if word.endswith("/") or name.startswith("."):
            continue
        for ext in extensions:
            if "." not in name or ext in LEFTOVER:
                out[f"{word}.{ext}"] = None
            elif ext == "~":
                out[word + "~"] = None
    return list(out)


def is_action(word: str) -> bool:
    """A plain GET on such a name may do something (end the session, delete ...)."""
    return bool(_ACTION.search(re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "-", word).lower())) or acts("/" + quote(word.lstrip("/"), safe="/?=&%"))


def page_words(resp: Resp, url: str, api: bool = False) -> list:
    """Path words used by one page, script or API description of the target."""
    host = urlsplit(url).netloc.lower()
    # Links to other hosts (CDNs, social networks) say nothing about this one.
    text = re.sub(r"(?:https?:)?//([^/\"'\s<>\\]{1,255})[^\"'\s<>\\]{0,2000}",
                  lambda m: m[0] if m[1].lower() == host else "", resp.body[:600_000], flags=re.I)
    if resp.is_json:
        kind = "api_spec"
        if not re.search(r'"(?:openapi|swagger)"', text[:5000]):
            return []
    else:
        kind = "js" if "javascript" in resp.content_type else "html"
    bank = collect_words([WordSource(kind, text, url)])
    useful = {"path", "file", "api_path", "js_route"}
    words = [w for w, s in bank.entries.items() if s.kinds & useful]
    return list(dict.fromkeys(words + (api_resource_wordlist(bank) if api else [])))


def title_of(resp: Resp) -> str:
    if not resp.is_html:
        return ""
    low = resp.body[:100_000].lower()
    start = low.find("<title")
    start = low.find(">", start) + 1 if start >= 0 else 0
    end = low.find("</title", start) if start else -1
    return clean(redact(" ".join(resp.body[start:end][:400].split())), 120) if end > 0 else ""


# ── the run ──────────────────────────────────────────────────────────────────

@dataclass
class Group:
    """Results that look alike, with the last exchange as their example."""

    hits: list = field(default_factory=list)
    example: Optional[Page] = None


@dataclass
class Directory:
    path: str
    level: int
    hits: list = field(default_factory=list)
    alike: dict = field(default_factory=dict)        # fingerprint -> Group
    strikes: int = 0
    add_slash: bool = False
    silent: list = field(default_factory=list)       # paths that GET did not find, for OPTIONS


class Discovery:
    """State of one run. ``run()`` fills ``found`` (path -> result dict)."""

    def __init__(self, session, url: str, words, *, extensions=(), depth: int = 1, api: bool = False,
                 use_page_words: bool = True, max_requests: int = 1500):
        u = urlsplit(url)
        if u.scheme not in ("http", "https") or not u.netloc:
            raise ValueError("url must be an absolute http(s) URL")
        self.session, self.client = session, session.client
        self.origin = f"{u.scheme}://{u.netloc}".lower()
        path = quote(u.path or "/", safe=_SAFE)
        if not path.endswith("/"):
            is_file = re.search(r"/[^/]*\.[A-Za-z][A-Za-z0-9]{1,5}$", path)        # "/index.php", but not "/v1.0"
            path = path.rsplit("/", 1)[0] + "/" if is_file else path + "/"
        self.base = path
        self.api, self.use_page_words = api, use_page_words
        self.extensions = list(extensions)
        self.depth, self.cap = min(max(depth, 1), 5), max(max_requests, 1)
        self.sent = self.silent = self.throttled = self.controls = self.pages = 0
        self.skipped, self.learned = {}, {}
        self.words = [w for w in words if self._allowed(w)]
        self.extra_paths: list = []                  # absolute paths named in robots.txt
        self.patterns: dict = {}                     # (method, directory, shape) -> [Pattern]
        self.found: dict = {}
        self.by_case: dict = {}                      # lower-case path -> Page of the first result
        self.ignores_case = False
        self.wildcards: list = []
        self.asked: set = set()
        self.queue: deque = deque()
        self.home: Resp = Resp()
        self.stopped, self.untested = "", 0
        self.headers = (("Accept", "application/json, */*;q=0.5"),) if api else ()

    def _allowed(self, word: str) -> bool:
        if is_action(word) and not self.session.allows_risk("state_changing"):
            self.skipped[word] = None
            return False
        return True

    # requests

    def ask(self, path: str, method: str = "GET") -> Resp:
        url = self.origin + path
        if not self.client.allows(url):
            return Resp(blocked=True, error="outside the engagement scope")
        for retry in (False, True):
            # Checked here, not by catching StopScan, so the results so far are kept.
            if self.client.stop.is_set():
                raise _Done("stopped by the operator")
            if self.sent >= self.cap or not self.client.remaining:
                raise _Done("request limit reached")
            self.sent += 1
            resp = self.session.send(Req(url, method, self.headers))
            if resp.status == 429 or (resp.status == 503 and resp.header("retry-after")):
                self.throttled += 1
                if self.throttled >= MAX_THROTTLED:
                    raise _Done("the target keeps answering 'too many requests'; use a lower rate")
                if not retry:
                    continue                         # the client waits before the next request
                return Resp(error="throttled")
            break
        self.silent = 0 if resp.ok else self.silent + 1
        if resp.ok:
            self.throttled = 0
        if self.silent >= MAX_SILENT:
            raise _Done(f"no answer to {MAX_SILENT} requests in a row: {clean(resp.error, 120)}")
        return resp

    # calibration

    def learn(self, method: str, parent: str, shape: str) -> list:
        """Ask for random names and remember how the server answers them."""
        known = self.patterns.setdefault((method, parent, shape), [])
        for i, n in enumerate((6, 11, 8)):
            path = parent + random_name(shape, n)
            resp = self.ask(path, method)
            if not resp.ok:
                continue
            page = Page(resp, path, method)
            fits = any(p.matches(page) for p in known)
            if not fits and not any(p.add(page) for p in known):
                known.append(Pattern(page))
            if i == 1 and fits:
                break                                # second name confirmed the first
        return known

    @staticmethod
    def key_of(page: Page) -> tuple:
        return page.method, page.path.rstrip("/").rsplit("/", 1)[0] + "/", shape_of(page.path)

    def is_noise(self, page: Page) -> bool:
        """Does this answer look like the one for a name that does not exist?"""
        if any(p.matches(page) for (m, _, _), ps in self.patterns.items() if m == page.method for p in ps):
            return True
        key = self.key_of(page)
        if key not in self.patterns and any(p.matches(page) for p in self.learn(*key)):
            return True
        if page.method == "HEAD" or 300 <= page.resp.status < 400:
            return False
        near = [p for ps in self.patterns.values() for p in ps if p.stable and p.shares(page, 0.5)]
        if not near:
            return False
        again = self.fetch(page.path, page.method)      # close to "not found": a real or a random difference?
        return any(p.rare_variation(page, again) for p in near)

    # results

    def reason(self, resp: Resp, method: str) -> str:
        s = resp.status
        if method == "OPTIONS":
            return "OPTIONS answers differently here"
        if s in (401, 407):
            return "needs authentication"
        if s == 403:
            return "forbidden"
        if s == 405:
            return "exists for another method"
        if s in NOT_FOUND:
            return "different 'not found' answer: route may exist"
        if s in (400, 415, 422):
            return "rejects the input"
        return "redirect" if 300 <= s < 400 else "server error" if s >= 500 else "answers" if s < 300 else "other"

    def record(self, d: Directory, page: Page) -> None:
        """Keep a result, unless its control shows that the target changed its "not found" answer."""
        resp, path, method, text = page.resp, page.path, page.method, page.resp.body
        hit = {"url": self.origin + path, "path": path, "method": method, "status": resp.status,
               "content_type": resp.content_type, "size": page.size, "words": len(text.split()),
               "lines": text.count("\n") + bool(text), "title": title_of(resp),
               "redirect": clean(redact(resp.header("location")), 300), "allow": clean(resp.header("allow"), 120),
               "reason": self.reason(resp, method), "prefix_rule": False, "name_rule": False, "directory": False}
        if self.home.ok and method == "GET" and resp.status == self.home.status and text and text == self.home.body:
            hit["reason"] = "same page as the start URL"
        if self.controls < MAX_CONTROLS:
            self.controls += 1
            other = control_path(path)
            reply = self.ask(other, method)
            hit["prefix_rule"] = reply.ok and Pattern(page).matches(Page(reply, other, method))
            # The name does not matter: does *any* name get this answer by now?
            if hit["prefix_rule"] and self.looks_random_now(page):
                return
            if resp.status in (403, 406) and not hit["prefix_rule"]:
                parent, _, name = path.rstrip("/").rpartition("/")
                other = f"{parent}/{_rand(9)}/{name}"
                reply = self.ask(other, method)
                # The same name without the directory: some gateways refuse everything below an unknown one.
                if reply.ok and Pattern(page).matches(Page(reply, other, method)):
                    other = f"{parent}/{_rand(9)}/{_rand(7)}"
                    hit["name_rule"] = not Pattern(page).matches(Page(self.ask(other, method), other, method))
                    if hit["name_rule"]:
                        hit["reason"] = "refused by its name everywhere: a firewall rule, no proof that it exists"
        to_self = 300 <= resp.status < 400 and _target(
            hit["url"], resp.header("location")) == (self.origin, path.lower() + "/")
        hit["directory"] = not hit["prefix_rule"] and not hit["name_rule"] and (
            to_self or path.endswith("/") or (shape_of(path) == "word" and resp.status in (200, 204, 401, 403, 405)))
        self.found[path] = hit
        d.hits.append(hit)
        self.session.log(f"{hit['status']} {method} {hit['url']}")

        place = "self/" if to_self else _template(page.location, path)
        size = (hit["words"] // 3, hit["lines"]) if not place else ()
        group = d.alike.setdefault((shape_of(path), method, resp.status, resp.content_type, place, size), Group())
        group.hits.append(hit)
        group.example = page
        if len(group.hits) % ALIKE == 0:
            self.recheck(d, group)

    def looks_random_now(self, page: Page) -> bool:
        return any(p.matches(page) for p in self.learn(*self.key_of(page)))

    def recheck(self, d: Directory, group: Group) -> None:
        """Many alike results: would a random name get the same answer now?"""
        if not self.looks_random_now(group.example):
            return                                   # they really are alike, e.g. "401" on every route
        for hit in group.hits:
            self.found.pop(hit["path"], None)
            d.hits.remove(hit)
        group.hits.clear()
        d.strikes += 1

    # one name

    def probe(self, d: Directory, path: str) -> None:
        if path in self.asked:
            return
        self.asked.add(path)
        ext = shape_of(path)[4:]
        page = self.fetch(path, "HEAD" if ext in HEAD_ONLY else "GET")
        if page.resp.ok and (self.api or page.resp.status not in NOT_FOUND) and not self.is_noise(page):
            if self.same_but_case(d, page):
                return
            self.record(d, page)
            self.learn_page(page.resp, self.origin + path)
        elif page.resp.ok and self.api and page.method == "GET":
            d.silent.append(path)

    def probe_options(self, d: Directory) -> None:
        """Names that GET did not find, once every name had its GET: a small budget must not go to the second question."""
        while d.silent and self.options_useful(d):
            page = self.fetch(d.silent[0], "OPTIONS")
            d.silent.pop(0)
            if page.resp.ok and page.resp.status not in NOT_FOUND and not self.is_noise(page):
                self.record(d, page)

    def same_but_case(self, d: Directory, page: Page) -> bool:
        """/Admin after /admin with the same answer, or a redirect that only changes the case."""
        low = page.path.lower()
        if 300 <= page.resp.status < 400:
            try:
                to = urlsplit(urljoin(self.origin + page.path, page.resp.header("location")))
            except ValueError:
                return False
            if f"{to.scheme}://{to.netloc}".lower() != self.origin or to.path == page.path or to.path.lower() != low:
                return False
            self.ignores_case = True
            self.probe(d, to.path)
            return True
        first = self.by_case.setdefault(low, page)
        same = first.path != page.path and first.kind == page.kind and first.lines == page.lines
        self.ignores_case |= same
        return same

    def fetch(self, path: str, method: str) -> Page:
        return Page(self.ask(path, method), path, method)

    def options_useful(self, d: Directory) -> bool:
        """False where OPTIONS gets the same empty yes for every name (CORS middleware)."""
        known = self.patterns.get(("OPTIONS", d.path, "word"))
        if known is None:
            known = self.learn("OPTIONS", d.path, "word")
        return bool(known) and not any(p.status < 400 and not p.allow for p in known)

    # words from the target

    def learn_page(self, resp: Resp, url: str) -> None:
        if not self.use_page_words or not resp.ok or resp.status != 200 or not resp.body \
                or self.pages >= MAX_LEARN_PAGES or not (
                    resp.is_html or resp.is_json or "javascript" in resp.content_type):
            return
        self.pages += 1
        known = set(self.words)
        for w in page_words(resp, url, self.api):
            if len(self.learned) >= MAX_LEARNED:
                return
            if w not in known and len(w) > 1 and self._allowed(w):
                self.learned[w] = None

    def start_pages(self) -> None:
        """Start page, up to three of its scripts, and robots.txt."""
        self.home = self.ask(self.base)
        if not self.home.ok:
            raise _Done("the start URL does not answer: " + clean(self.home.error, 200))
        if not self.use_page_words:
            return
        self.learn_page(self.home, self.origin + self.base)
        sources = re.findall(r"<script[^>]{0,300}?\ssrc\s*=\s*[\"']?([^\"'\s>]{1,500})", self.home.body[:400_000], re.I)
        local = []
        for src in sources:
            try:
                u = urlsplit(urljoin(self.origin + self.base, src))
            except ValueError:
                continue
            if f"{u.scheme}://{u.netloc}".lower() == self.origin and u.path not in local:
                local.append(u.path)
        for path in local[:3]:
            self.learn_page(self.ask(quote(path, safe=_SAFE)), self.origin + path)
        robots = self.ask("/robots.txt")
        if robots.ok and robots.status == 200 and not robots.is_html:
            for group in parse_robots(robots.body).groups:
                for rule in group.rules:
                    p = rule.pattern.rstrip("$").rstrip("*")
                    if len(p) > 1 and "*" not in p and "?" not in p and ".." not in p and p not in self.extra_paths \
                            and len(self.extra_paths) < MAX_ROBOTS and self._allowed(p):
                        self.extra_paths.append(quote(p, safe=_SAFE))

    # walking

    def names(self, d: Directory):
        """Learned words first (they fit this target), then the list, then words learned meanwhile."""
        done: set = set()
        lists = [expand(list(self.learned), self.extensions), expand(self.words, self.extensions)]
        while lists:
            for w in lists.pop(0):
                # Long entries are site-root locations, pointless inside every subdirectory.
                fresh = w not in done
                done.add(w)
                if fresh and (d.level == 1 or "/" not in w.rstrip("/")):
                    yield w
            if not lists and set(self.learned) - done:
                lists.append(expand([w for w in self.learned if w not in done], self.extensions))

    def enter(self, d: Directory) -> bool:
        """Learn "not found" for the directory; False when nothing can be told apart in it."""
        known = self.patterns.get(("GET", d.path, "word")) or self.learn("GET", d.path, "word")
        where, sample = "", d.path + "x"
        for p in known:
            if not (300 <= p.status < 400 and p.location):
                continue
            origin, path = _target(self.origin + sample, _fill(p.location, sample))
            if origin and origin != self.origin:
                where = f"every name is redirected to {origin}"
            elif path == sample.lower() + "/":
                d.add_slash = True                   # the server completes every name; ask for the final form
        if not where and d.level > 1 and not d.add_slash and known and \
                not any(p.status in (*NOT_FOUND, *((400, 405) if self.api else ())) for p in known):
            where = f"every name is answered with {known[0].status}"
        if not where and len(known) >= 3:
            where = "random names get a different answer every time"
        if where:
            self.wildcards.append({"directory": self.origin + d.path, "reason": where})
        return not where

    @staticmethod
    def path_of(d: Directory, word: str) -> str:
        path = d.path + quote(word, safe=_SAFE)
        return path + "/" if d.add_slash and shape_of(path) == "word" else path

    def walk(self, d: Directory) -> None:
        if not self.enter(d):
            return
        if d.level == 1:
            for path in self.extra_paths:
                self.probe(d, path)
        for word in self.names(d):
            self.probe(d, self.path_of(d, word))
            if d.strikes >= MAX_STRIKES:
                self.wildcards.append({"directory": self.origin + d.path,
                                       "reason": "random names keep looking like results"})
                return
        self.probe_options(d)
        for group in d.alike.values():
            if len(group.hits) >= ALIKE_END and len(group.hits) % ALIKE:
                self.recheck(d, group)
        if d.level < self.depth:
            # A redirect to "name/" is the clearest sign of a directory, so those come first.
            for hit in sorted((h for h in d.hits if h["directory"]), key=lambda h: h["status"] // 100 != 3):
                sub = hit["path"].rstrip("/") + "/"
                if all(q.path != sub for q in self.queue):
                    self.queue.append(Directory(sub, d.level + 1))

    def run(self) -> "Discovery":
        try:
            self.start_pages()
            self.queue.append(Directory(self.base, 1))
            while self.queue:
                self.walk(self.queue[0])
                self.queue.popleft()
        except _Done as exc:
            self.stopped = str(exc)
            if self.queue:
                d = self.queue[0]
                self.untested = sum(self.path_of(d, w) not in self.asked for w in expand(self.words, self.extensions)
                                    if d.level == 1 or "/" not in w.rstrip("/"))
        return self


GROUPS = (("open", lambda s: s < 300), ("protected", lambda s: s in (401, 403, 407)),
          ("other method or input", lambda s: s in (400, 405, 415, 422)), ("redirect", lambda s: 300 <= s < 400),
          ("server error", lambda s: s >= 500), ("other", lambda s: True))


def group_of(hit: dict) -> str:
    if hit["method"] == "OPTIONS":
        return "other method or input"
    return next(name for name, test in GROUPS if test(hit["status"]))


def _line(hit: dict) -> str:
    size = f"{hit['size']}b" if hit["size"] >= 0 else "size unknown"
    parts = [str(hit["status"]), hit["method"], hit["url"], f"[{hit['content_type'] or 'no type'}, {size}]"]
    if hit["redirect"]:
        parts.append("-> " + hit["redirect"])
    if hit["title"]:
        parts.append(json.dumps(hit["title"], ensure_ascii=False))
    if hit["allow"]:
        parts.append("allow: " + hit["allow"])
    if hit["reason"].startswith(("same page", "different")):
        parts.append("(" + hit["reason"] + ")")
    if hit["name_rule"]:
        parts.append("(" + hit["reason"] + ")")
    if hit["prefix_rule"]:
        parts.append("(any name starting like this)")
    return " ".join(parts)


def summarise(run: Discovery) -> ToolResult:
    order = [name for name, _ in GROUPS]
    hits = sorted(run.found.values(), key=lambda h: (order.index(group_of(h)), h["prefix_rule"], h["path"]))
    groups = Counter(group_of(h) for h in hits)
    lines = [f"{len(hits)} results, {run.sent} requests, "
             f"{len(run.learned)} words learned from the target's own pages"]
    for name in order:
        part = [h for h in hits if group_of(h) == name]
        if part:
            lines.append(f"{name} ({len(part)}):")
            lines += ["  " + _line(h) for h in part[:60]]
            if len(part) > 60:
                lines.append(f"  ... {len(part) - 60} more in the data")
    odd = {f"{p.status} {p.content_type}".strip() for (method, parent, _), ps in run.patterns.items()
           if method == "GET" and parent == run.base for p in ps if p.status not in NOT_FOUND}
    if odd:
        lines.append("names that do not exist are answered here with: " + ", ".join(sorted(odd)[:5]))
    if run.ignores_case:
        lines.append("upper and lower case are the same to this server: each page is listed once")
    lines += [f"left out {w['directory']}: {w['reason']}" for w in run.wildcards]
    if run.stopped:
        waiting = max(len(run.queue) - 1, 0)
        lines.append(f"ended early: {run.stopped} (about {run.untested} names"
                     + (f" and {waiting} directories" if waiting else "") + " not tried"
                     + (f", OPTIONS not sent for {len(run.queue[0].silent)}" if run.queue and run.queue[0].silent else "") + ")")
    if run.skipped:
        lines.append(f"not requested because the name suggests an action: {', '.join(list(run.skipped)[:10])}")
    data = {
        "base": run.origin + run.base, "mode": "api" if run.api else "content", "requests": run.sent,
        "found": [{**h, "group": group_of(h)} for h in hits], "groups": dict(groups),
        "not_found_answers": [{"directory": parent, "name_kind": shape, **p.describe()}
                              for (_, parent, shape), ps in run.patterns.items() for p in ps][:200],
        "wildcards": run.wildcards, "learned_words": list(run.learned), "skipped_names": list(run.skipped)[:200],
        "stopped": run.stopped, "names_not_tried": run.untested if run.stopped else 0,
    }
    return ToolResult(data=data, lines=[clean(ln, 600) for ln in lines], urls=[h["url"] for h in hits])


def run(session, params: dict) -> ToolResult:
    if not session.client.allows(params["url"]):
        raise ValueError("url is outside the engagement scope")
    api = bool(params.get("api"))
    if params.get("wordlist"):
        words = parse_words(params["wordlist"])
        if not words:
            raise ValueError("the word list holds no usable names")
    else:
        words = wordlists.api_routes() if api else wordlists.paths()
    job = Discovery(session, params["url"], words, extensions=parse_extensions(params.get("extensions") or ""),
                    depth=params.get("depth") or 1, api=api, use_page_words=params.get("use_page_words") is not False,
                    max_requests=params.get("max_requests") or 1500)
    session.partial = lambda: summarise(job)
    return summarise(job.run())
