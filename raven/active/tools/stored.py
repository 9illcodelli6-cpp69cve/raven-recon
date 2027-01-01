"""Stored (second-order) injection: write harmless markers with YOUR OWN test account, then look for them on
the pages that show the data.

``--request`` holds the write as captured (raw HTTP, curl, HAR, Burp, Postman; ``###`` lines separate several raw
ones), ``--read-urls`` the pages where the data may show up. Besides those, the redirect target of the write, its
own URL, its Referer and the GET requests in the same file are read. ``--crawl`` also looks through up to 25 pages.

What is written, in this order, with every tested field in the same request:

1. a random marker per field (``rvn...``). Each page then shows which field appears where and in which context;
2. the special characters ``'"`</>\\``, and arithmetic in the syntax of the common template engines. Fields seen in a
   CSV file also start with ``=``;
3. per field, one inert breakout for its context (an unknown element or attribute, ``typeof(marker)`` in a script),
   the same arithmetic alone, ``@`` for CSV. What worked is repeated with a new marker.

``stored.xss`` needs a parser that sees the marker as markup or code (the proof logic of ``xss.reflected``),
``stored.template`` the product between two markers while plain ``a*b`` is left alone, ``stored.csv_formula`` a cell that
starts with our formula character. No payload does anything. With a second account (``--identity``) the pages are also read
as that account; without one a proven page is fetched once without a session. That decides the severity.

Only text fields are changed: passwords, tokens, e-mail addresses, user names, ids, numbers, dates and option-like fields
keep their value unless named in ``--fields`` (credentials always do). Cleanup: an update (PUT, PATCH, or a POST that
replaced its earlier values or belongs to a page with the same URL) is sent once more with the captured values. Entries
created by other requests stay and are listed for you to remove.

Requests: at most ``max_writes`` writes (default 6, restoring included) and ``max_requests`` in all (default 80). Runs only with
``state_changing`` allowed. Limits: no multipart bodies, no one-time CSRF tokens, no browser (DOM sinks are not seen).
"""
from __future__ import annotations

import csv
import html
import io
import json
import re
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urljoin, urlsplit

from ...analysis import clean
from ..checks import ssti, xss
from ..checks.redirect import name_words
from ..engine import origin_of, request_key
from ..http import Req, Resp, StopScan
from ..model import SEVERITIES, Finding, _json_paths, insertion_points, json_path_label
from ..session import Param, ToolResult
from .authz import _cred_field, _cred_header
from .crawl import _STATIC, crawl, dangerous
from .race import SCHEME, never_left, no_connection, parse_requests

NAME = "stored"
HELP = "find where your own stored input shows up, and prove stored XSS, template and CSV injection (writes data)"
PARAMS = (
    Param("request", "the write request(s): raw HTTP, curl, HAR, Burp or Postman", kind="text", required=True, file=True),
    Param("read_urls", "pages where the data may show up; repeat for more", kind="list"),
    Param("fields", "fields to test (default: the ones that look like free text)", kind="list"),
    Param("crawl", "also look through up to 25 crawled pages", kind="bool", default=False),
    # Not called "identity": that is the command line option that defines the accounts.
    Param("reader", "label of the second account that only reads (default: the first --identity given)"),
    Param("max_writes", "write requests, restoring included (2 to 20)", kind="int", default=6),
    Param("max_requests", "requests in all", kind="int", default=80),
    SCHEME,
)
MAX_FIELDS, MAX_PAGES, MAX_WATCH, CRAWL_PAGES, MAX_PLANS = 20, 30, 8, 25, 3
RESERVE = 3                 # requests kept for restoring and checking it
OWNER, ANYONE = "writer", "no session"
URL_PREFIX = "https://example.com/"

_KEEP = frozenset(
    "id ids uid uuid guid email mail username login userid handle role roles type kind status state lang language locale country "
    "currency timezone tz method action op operation format date time birthday dob phone mobile tel zip postcode card iban amount "
    "price qty quantity page sort order limit offset enabled active visibility version captcha code submit utf8 commit".split())
_PLAIN = re.compile(r"[-+]?\d[\d.,:/ -]*|true|false|on|off|yes|no|null|[^@\s]+@[^@\s]+\.\w+|[0-9a-f-]{16,}|\d{4}-\d\d-\d\d[T\d:.Z+-]*", re.I)
_LOGIN = re.compile(r"/(?:log|sign)[-_]?in\b|/auth\b|/sso\b", re.I)
_FIXES = {
    "stored.xss": "Encode stored data for the exact context where it is printed, on every page that prints it, and add a "
                  "nonce-based Content-Security-Policy as a second layer.",
    "stored.template": "Never build a template from stored input: keep the template constant and pass the value as a variable.",
    "stored.csv_formula": "On export, prefix cells that start with = + - @ tab or CR with a single quote, and quote every cell.",
}
_INFO = {
    "stored.xss": ("Stored cross-site scripting", "CWE-79", ("https://portswigger.net/web-security/cross-site-scripting/stored",)),
    "stored.template": ("Stored input is evaluated as a template on the server", "CWE-1336",
                        ("https://portswigger.net/web-security/server-side-template-injection",)),
    "stored.csv_formula": ("Stored input becomes a formula in a CSV export", "CWE-1236",
                           ("https://owasp.org/www-community/attacks/CSV_Injection",)),
}


class _Spent(Exception):
    """The tool's own limit is reached: stop testing, restore, report."""


class _Lost(Exception):
    """The server cannot be reached, so nothing was written."""


# ── fields ───────────────────────────────────────────────────────────────────

@dataclass
class Field:
    """One text field of the write, and what is known about where it goes."""

    index: int                      # position among the insertion points of the request
    label: str
    value: str
    prefix: str = ""                # a URL field keeps the shape of a URL
    marker: str = ""
    sinks: dict = field(default_factory=dict)       # (url, reader) -> row of the map
    plans: dict = field(default_factory=dict)       # (url, reader) -> possible breakouts
    todo: list = field(default_factory=list)        # breakouts left to try, best first
    kept: dict = field(default_factory=dict)        # (url, reader) -> characters that survive
    xss: list = field(default_factory=list)         # proofs: (plan, write request, url, reader, Resp, text, place, marker)
    template: list = field(default_factory=list)    # (probe, write request, url, Resp, rendered, control seen)
    formula: list = field(default_factory=list)     # (character, write request, url, Resp)
    syntax: str = ""
    audience: str = ""
    tries: int = 0                  # repeats of template and CSV probes


def last_name(label: str) -> str:
    """``user[bio]`` / ``user.bio`` / ``tags[0]`` -> the name that describes the value."""
    parts = [p for p in re.split(r"[.\[\]]+", label) if p and not p.isdigit()]
    return parts[-1] if parts else label


def text_fields(req: Req, wanted=()) -> tuple:
    """``(fields, left out with the reason)``. Wanted names override the guess, except for credentials."""
    strings = None
    if req.body.lstrip()[:1] in ("{", "["):
        try:
            strings = {json_path_label(p): isinstance(v, str) for p, v in _json_paths(json.loads(req.body))}
        except (ValueError, RecursionError):
            pass
    out, left = [], {}
    for i, p in enumerate(insertion_points(req, limit=500)):
        if p.kind not in ("form", "json"):
            continue
        name = last_name(p.name)
        if _cred_field(name, p.value) or re.search(r"csrf|xsrf|nonce|captcha|otp", name, re.I):
            left[p.name] = "credential or token"
        elif wanted and not {p.name, name} & set(wanted):
            left[p.name] = "not asked for"
        elif not wanted and strings is not None and not strings.get(p.name):
            left[p.name] = "not a string"
        elif not wanted and (name_words(name) & _KEEP or _PLAIN.fullmatch(p.value[:200].strip())):
            left[p.name] = "id, address, number or option"
        elif len(out) >= MAX_FIELDS:
            left[p.name] = f"only {MAX_FIELDS} fields per request"
        else:
            out.append(Field(i, p.name, p.value, URL_PREFIX if re.match(r"https?://", p.value, re.I) else ""))
    return out, left


def fill(req: Req, values: dict) -> Req:
    """``req`` with several insertion points replaced (index -> text)."""
    for i, value in values.items():
        req = insertion_points(req, limit=500)[i].build(value)
    return req


def is_csv(resp: Resp) -> bool:
    return resp.ok and resp.status == 200 and (
        resp.content_type in ("text/csv", "application/csv", "text/tab-separated-values", "text/comma-separated-values")
        or bool(re.search(r"filename\*?=[^;]{0,300}\.(?:csv|tsv)\b", resp.header("content-disposition")[:2000], re.I)))


def formula_cell(text: str, char: str, marker: str) -> bool:
    """True when a cell starts with ``char`` and holds ``marker``. An added quote, tab or space makes it harmless."""
    text = text[:xss.MAX_TEXT]
    delimiter = max(",;\t", key=text.partition("\n")[0].count)
    try:
        return any(c.startswith(char) and marker in c for row in csv.reader(io.StringIO(text), delimiter=delimiter) for c in row)
    except csv.Error:
        return False


# ── the run ──────────────────────────────────────────────────────────────────

@dataclass
class Job:
    req: Req
    fields: list
    sent: int = 0
    accepted: int = 0               # writes that were stored or may have been
    flying: bool = False            # a write is on its way: when the run is cut off now, it may arrive
    replaced: bool = False          # a new write made the old marker disappear
    added: bool = False             # old and new markers stand side by side
    created: bool = False           # a write was answered with 201
    answered: set = field(default_factory=set)      # paths that answered a GET with 200
    markers: list = field(default_factory=list)
    restored: str = ""              # what became of the data


class StoredRun:
    def __init__(self, session, params: dict):
        self.s, self.client = session, session.client
        self.read_urls, self.wanted = params["read_urls"], params["fields"]
        self.crawl_pages, self.label = params["crawl"], params["reader"] or next(iter(session.identities), "")
        if self.label and self.label not in session.identities:
            raise ValueError(f"unknown identity {self.label!r}: define it with --identity {self.label}='Cookie: ...'")
        self.max_writes = params["max_writes"]
        if not 2 <= self.max_writes <= 20:
            raise ValueError("max_writes must be 2 to 20")
        self.limit = min(params["max_requests"], self.client.remaining)
        if self.limit < 10:
            raise ValueError("at least 10 requests are needed")
        self.used = 0
        self.writes: list = []
        self.jobs: list = []
        self.notes: list = []
        self.findings: list = []
        self.left_out: dict = {}
        self.pages: list = []
        self.neutral = tuple((k, v) for k, v in self.client.headers if not _cred_header(k, v))

    # -- traffic
    def _send(self, req: Req, *, final: bool = False, **kw) -> Resp:
        if self.used >= self.limit - (0 if final else RESERVE):
            raise _Spent(f"request limit reached ({self.limit})")
        self.used += 1
        return self.client.send(req, **kw)

    def read(self, job: Job, url: str, reader: str, final: bool = False) -> Resp:
        if reader == OWNER:
            # The session of the captured request goes only to the origin it was captured at.
            own = tuple(h for h in job.req.headers if _cred_header(*h)) if origin_of(url) == origin_of(job.req.url) else ()
            resp = self._send(Req(url, headers=own), final=final)
        else:
            extra = self.s.identities.get(reader, {}) if reader != ANYONE else {}
            resp = self._send(Req(url, headers=(*self.neutral, *extra.items())), identity=False, final=final)
        if resp.ok and resp.status == 200:
            job.answered.add(urlsplit(url).path)
        return resp

    def write(self, job: Job, values: dict, final: bool = False) -> tuple:
        """Send the write with ``values`` (Field index -> text); returns ``(request, response, accepted)``."""
        if len(self.writes) >= self.max_writes - (0 if final else 1 if self._may_restore(job) else 0):
            raise _Spent(f"write limit reached ({self.max_writes})")
        req = fill(job.req, values)
        names = {f.index: f.label for f in job.fields}
        row = {"method": req.method, "url": req.url, "status": 0, "accepted": False,
               "values": {names[i]: clean(v, 400) for i, v in values.items()}}
        self.writes.append(row)         # before sending: a write that is cut off may still have arrived
        job.sent, job.flying = job.sent + 1, True
        try:
            resp = self._send(req, final=final)
            if never_left(resp):
                raise _Lost(no_connection(req, resp))
        except (_Spent, _Lost, StopScan):       # all three mean: this write was not sent
            self.writes.pop()
            job.sent, job.flying = job.sent - 1, False
            raise
        job.flying = False
        where = resp.header("location")
        login = 300 <= resp.status < 400 and _LOGIN.search(where) and not _LOGIN.search(urlsplit(req.url).path)
        accepted = resp.ok and resp.status < 400 and not login
        row.update(status=resp.status, accepted=accepted)
        job.created = job.created or resp.status == 201
        job.accepted += accepted or resp.status >= 500 or not resp.ok       # a failed write may have been stored
        if login:
            self.notes.append(f"the write was redirected to a login page ({where[:120]}): is the session still valid?")
        return req, resp, accepted

    @staticmethod
    def _may_restore(job: Job) -> bool:
        return job.req.method in ("PUT", "PATCH") or job.replaced or not job.added

    # -- step 1: where does it show up
    def candidates(self, job: Job, resp: Resp) -> list:
        url, out = job.req.url, []
        for raw in (*self.read_urls, urljoin(url, resp.header("location")), url, job.req.header("referer"), *self.pages):
            raw = raw.split("#")[0]
            if raw and raw not in out and self.client.allows(raw) and not dangerous(raw) \
                    and not any(m in raw.lower() for m in job.markers):     # a marker in the URL would only be reflected
                out.append(raw)
        return out[:MAX_PAGES]

    def note_sinks(self, job: Job, fields: list, url: str, reader: str, resp: Resp) -> None:
        text, kind = resp.body[:xss.MAX_TEXT], xss.rendered_as(resp)
        for f in fields:
            count = len(xss._offsets(text, f.marker)) if resp.ok else 0
            if not count:
                continue
            plans, contexts = [], []
            if kind:
                bare = text.replace(f.prefix + f.marker, f.marker) if f.prefix else text
                plans = xss.plans(bare, f.marker, kind)
                contexts = list(dict.fromkeys(p.context for p in plans)) or sorted(
                    {c for _, (c, _d) in xss._contexts(bare, f.marker, kind)})
            f.sinks[url, reader] = {
                "field": f.label, "url": url, "reader": reader, "format": "csv" if is_csv(resp) else kind or resp.content_type or "?",
                "contexts": contexts[:10], "occurrences": count, "unencoded": None}
            f.plans[url, reader] = plans

    def look(self, job: Job, fields: list, resp: Resp) -> None:
        readers = [OWNER] + ([self.label] if self.label else [])
        for url in self.candidates(job, resp):
            for reader in readers:
                self.note_sinks(job, fields, url, reader, self.read(job, url, reader))
        if self.crawl_pages:
            self.crawl_pages = False
            self._crawl(job, fields)

    def _crawl(self, job: Job, fields: list) -> None:
        room = min(CRAWL_PAGES, self.limit - self.used - 4 * RESERVE)
        if room < 1:
            return
        seen: dict = {}

        def observe(req, resp):
            if any(xss._offsets(resp.body[:xss.MAX_TEXT], f.marker) for f in fields):
                seen[req.url] = resp

        before = self.client.sent
        self.client.observers.append(observe)
        try:
            crawl(self.s, self.read_urls or [origin_of(job.req.url)], max_pages=room, js=False, known_files=False)
        finally:
            self.client.observers.remove(observe)
            self.used += self.client.sent - before
        for url, resp in seen.items():
            if (url, OWNER) not in {k for f in fields for k in f.sinks} and not any(m in url.lower() for m in job.markers):
                self.note_sinks(job, fields, url, OWNER, resp)
                if self.label:
                    self.note_sinks(job, fields, url, self.label, self.read(job, url, self.label))

    def first_round(self, job: Job) -> list:
        """Markers in all fields; halves when the server refuses them together. Returns the fields that came back."""
        queue = [job.fields]
        while queue:
            batch = queue.pop(0)
            for f in batch:
                f.marker = xss.new_marker()
                job.markers.append(f.marker)
            _, resp, accepted = self.write(job, {f.index: f.prefix + f.marker for f in batch})
            if accepted:
                self.look(job, batch, resp)
            elif len(batch) > 1 and resp.status in (400, 409, 422):
                queue += [batch[:len(batch) // 2], batch[len(batch) // 2:]]
        return [f for f in job.fields if f.sinks]

    # -- step 2 and 3
    def watch(self, fields: list) -> list:
        """The pages to read again: the most telling page of every field, then the second of every field ..."""
        ranked = []
        for f in fields:
            best = sorted(f.sinks, key=lambda k: (not f.plans[k], f.sinks[k]["format"] != "csv", k[1] == OWNER))
            ranked += enumerate(best)
        return list(dict.fromkeys(k for _, k in sorted(ranked, key=lambda r: r[0])))[:MAX_WATCH]

    def reread(self, job: Job, fields: list, marks: dict) -> dict:
        """Read the watched pages; learns on the way whether a write replaces the previous one."""
        got = {k: self.read(job, *k) for k in self.watch(fields)}
        for f in fields:
            for key in f.sinks.keys() & got.keys():
                text = got[key].body[:xss.MAX_TEXT]
                if xss._offsets(text, marks[f.index]):
                    if xss._offsets(text, f.marker):
                        job.added = True
                    else:
                        job.replaced = True
        for f in fields:
            f.marker = marks[f.index]
        job.markers += marks.values()
        return got

    def probe_round(self, job: Job, fields: list) -> None:
        """Which characters survive, and is arithmetic evaluated? The second try leaves the arithmetic out."""
        for arithmetic in (True, False):
            todo = [f for f in fields if not f.kept and (arithmetic or any(f.plans.values()))]
            if not todo:
                return
            values, marks, ends, probes = {}, {}, {}, {}
            for f in todo:
                a, b = xss.new_marker(), xss.new_marker()
                probes[f.index] = [ssti.make_probe(s) for s in ssti.POLYGLOT] if arithmetic else []
                start = f.prefix or ("=" if any(s["format"] == "csv" for s in f.sinks.values()) else "")
                chars = xss.PROBE_CHARS if any(f.plans.values()) else ""
                values[f.index] = " ".join([start + a + chars + b, *(p.payload for p in probes[f.index])])
                marks[f.index], ends[f.index] = a, b
            req, _, accepted = self.write(job, values)
            if not accepted:
                continue
            got = self.reread(job, todo, marks)
            for f in todo:
                for key in f.sinks.keys() & got.keys():
                    resp, text = got[key], got[key].body[:xss.MAX_TEXT]
                    segments = xss._segments(text, marks[f.index], ends[f.index])
                    if segments:
                        raw = set().union(*map(xss._survivors, segments))
                        f.kept[key] = (raw, raw.union(*(xss._survivors(html.unescape(s)) for s in segments)))
                        if f.plans[key]:
                            f.sinks[key]["unencoded"] = "".join(c for c in xss.PROBE_CHARS if c in raw)
                    self._csv(f, values[f.index], marks[f.index], req, key, resp)
                    for p in probes[f.index]:
                        hit = not f.syntax and ssti._evaluated(p, text)
                        if hit:
                            f.syntax = p.syntax
                            f.template.append((p, req, key[0], resp, hit[0], False))

    @staticmethod
    def _csv(f: Field, value: str, marker: str, req: Req, key: tuple, resp: Resp) -> None:
        if value[:1] in ("=", "@") and is_csv(resp) and formula_cell(resp.body, value[0], marker) \
                and value[0] not in [c for c, *_ in f.formula]:
            f.formula.append((value[0], req, key[0], resp))

    def choose(self, f: Field) -> None:
        """Breakouts that can work with the characters that survived."""
        found = {}
        for key, plans in f.plans.items():
            raw, decoded = f.kept.get(key, (None, None))
            if raw is None and f.kept:
                continue
            for p in plans if raw is None else [p for p in plans if p.need <= (decoded if p.decoded else raw)]:
                found.setdefault((p.kind, p.template), p)
        f.todo = sorted(found.values(), key=lambda p: xss._RANK[p.kind])[:MAX_PLANS if f.kept else 1]

    @staticmethod
    def busy(f: Field) -> bool:
        return bool(f.todo) or f.tries < 2 and (len(f.template) == 1 or len(f.formula) == 1)

    def proof_rounds(self, job: Job, fields: list) -> None:
        alone = False
        while True:
            work = [f for f in fields if self.busy(f)][:1 if alone else None]
            if not work:
                return
            values, marks, probes, controls = {}, {}, {}, {}
            for f in work:
                mark, plan = xss.new_marker(), f.todo[0] if f.todo else None
                text = plan.template.replace(xss.MARK, mark) if plan else mark
                whole = plan is not None and plan.kind in ("url", "script-src")     # must start the value
                if f.prefix and not whole:
                    text = f.prefix + text
                elif len(f.formula) == 1 and not whole:
                    text = "@" + text
                    f.tries += len(f.template) != 1
                values[f.index], marks[f.index] = text, mark
                if len(f.template) == 1:
                    probe, (a, b), left, right = ssti.make_probe(f.syntax), ssti._operands(), ssti._mark(), ssti._mark()
                    values[f.index] += f" {probe.payload} {left}{a}*{b}{right}"
                    probes[f.index], controls[f.index] = probe, rf"{left}\W{{0,3}}{ssti._number(a * b)}\W{{0,3}}{right}"
                    f.tries += 1
            req, _, accepted = self.write(job, values)
            if not accepted:
                alone = True                # one refused value must not hide the others
                for f in work:
                    f.todo = f.todo[1:]
                continue
            got = self.reread(job, work, marks)
            for f in work:
                for key in f.sinks.keys() & got.keys():
                    resp, text = got[key], got[key].body[:xss.MAX_TEXT]
                    self._csv(f, values[f.index], marks[f.index], req, key, resp)
                    if f.index in probes and len(f.template) == 1:
                        hit = ssti._evaluated(probes[f.index], text)
                        if hit and not re.search(controls[f.index], text, re.I):
                            f.template.append((probes[f.index], req, key[0], resp, hit[0], True))
                if f.todo:
                    self._judge(job, f, req, got, marks, values, work)

    def _judge(self, job, f, req, got, marks, values, work) -> None:
        plan, mark, hits = f.todo[0], marks[f.index], []
        others = [(values[o.index], marks[o.index]) for o in work if o is not f]
        for key in f.sinks.keys() & got.keys():
            resp, kind = got[key], xss.rendered_as(got[key])
            text = resp.body[:xss.MAX_TEXT]
            for value, plain in others:         # a breakout of another field must not open the context of this one
                text = text.replace(value, plain)
            shown = xss.proof(text, mark, plan.kind, kind) if kind else None
            if shown:
                hits.append((plan, req, *key, resp, *shown, mark))
        if not hits:
            f.todo = [] if f.xss else f.todo[1:]
            return
        hits.sort(key=lambda h: h[3] == OWNER)
        f.xss.append(hits[0])
        f.todo = [plan] if len(f.xss) < 2 else []
        if hits[0][3] != OWNER:
            f.audience = f"the second account {self.label!r}"
        elif not self.label and not f.audience:
            f.audience = "-"
            resp = self.read(job, hits[0][2], ANYONE)
            kind = xss.rendered_as(resp)
            if kind and xss.proof(resp.body[:xss.MAX_TEXT], mark, plan.kind, kind):
                f.audience = "a visitor without a session"

    # -- step 4: leave it as it was
    def restore(self, job: Job) -> None:
        url = f"{job.req.method} {job.req.url}"
        if not job.accepted:
            job.restored = "nothing to clean up: no write was accepted"
            return
        put = job.req.method in ("PUT", "PATCH")
        update = put or not job.created and not job.added and (
            job.replaced or urlsplit(job.req.url).path in job.answered)
        if not update:
            job.restored = (f"NOT restored: {url} seems to create a new entry each time. Remove by hand the entries that contain "
                            + ", ".join(job.markers[:12]) + (" ..." if len(job.markers) > 12 else ""))
            return
        try:
            _, resp, accepted = self.write(job, {}, final=True)
        except (_Spent, _Lost) as exc:
            job.restored = f"NOT restored, {exc}: {url} still holds test data ({', '.join(job.markers[-3:])})"
            return
        if not accepted:
            job.restored = f"NOT restored: the original values were refused (HTTP {resp.status}). Set the fields again by hand: {url}"
            return
        left = []
        for key in self.watch([f for f in job.fields if f.sinks])[:min(RESERVE - 1, self.limit - self.used)]:
            text = self.read(job, *key, final=True).body[:xss.MAX_TEXT]
            left += [key[0]] if any(xss._offsets(text, m) for m in job.markers) else []
        job.restored = f"restored: {url} was sent again with the values of your captured request" + (
            f", but a marker still shows on {left[0]} (a cache, a history or a second copy)" if left else "") + (
            "" if put else ". If this POST creates entries after all, remove the ones that contain rvn...")

    # -- all of it
    def run(self, reqs: list) -> None:
        seen = set()
        for req in reqs:
            if req.method not in ("POST", "PUT", "PATCH"):
                if req.method == "GET" and not _STATIC.search(urlsplit(req.url).path) and not req.url.endswith(".js") \
                        and req.url not in self.pages:
                    self.pages.append(req.url)
                continue
            key, name = request_key(req), f"{req.method} {req.url}"[:200]
            if key in seen:
                continue
            seen.add(key)
            fields, left = text_fields(req, self.wanted)
            if not self.client.allows(req.url):
                self.notes.append(f"left out, outside the engagement scope: {name}")
            elif dangerous(req.url, not req.state_changing):
                self.notes.append(f"left out, the URL looks destructive: {name}")
            elif not self.wanted and any(re.search(r"passw|pwd", n, re.I) for n in left):
                self.notes.append(f"left out, it carries a password (login, registration?); name the fields to test it: {name}")
            elif not fields:
                self.notes.append(f"left out, no text field found (multipart bodies are not supported); name the fields: {name}")
            else:
                self.jobs.append(Job(req, fields))
                self.left_out[name] = left
        dead: set = set()
        for job in self.jobs:
            if self.max_writes - len(self.writes) < 2 or self.limit - self.used < 2 * RESERVE:
                self.notes.append(f"not tested, the limit is used up: {job.req.method} {job.req.url}"[:300])
                continue
            if origin_of(job.req.url) in dead:
                self.notes.append(f"not tested, no connection: {job.req.method} {job.req.url}"[:300])
                continue
            try:
                fields = self.first_round(job)
                self.probe_round(job, fields)
                for f in fields:
                    self.choose(f)
                self.proof_rounds(job, fields)
            except _Spent as exc:
                self.notes.append(str(exc) + ": testing stopped early")
            except _Lost as exc:
                dead.add(origin_of(job.req.url))
                self.notes.append(str(exc))
            except StopScan:
                raise
            except Exception as exc:        # whatever went wrong, the operator's data comes first
                self.notes.append(f"testing stopped: {type(exc).__name__}: {exc}"[:300])
            self.restore(job)
        for job in self.jobs:
            for f in job.fields:
                self.findings += report(f)

    def result(self) -> ToolResult:
        rows = [row for job in self.jobs for f in job.fields for row in f.sinks.values()]
        lines = []
        for i, w in enumerate(self.writes, 1):
            values = ", ".join(f"{k}={v[:70]!r}" for k, v in w["values"].items()) or "the original values"
            lines.append(f"write {i}: {w['method']} {w['url']} -> {w['status'] or 'no answer'}"
                         f"{'' if w['accepted'] else ' (refused)'}: {values}"[:700])
        for r in rows:
            raw = "" if r["unencoded"] is None else f", unencoded: {r['unencoded'] or 'none'}"
            lines.append(f"{r['field']} -> {r['url']} (as {r['reader']}): {', '.join(r['contexts']) or r['format']}{raw}"[:400])
        lines += [f"{f.label}: not seen on any page read" for job in self.jobs if job.accepted for f in job.fields if not f.sinks]
        for job in self.jobs:
            if job.sent:
                lines.append(job.restored or (
                    f"NOT restored, the run was stopped: {job.req.method} {job.req.url} still holds test data ("
                    + ", ".join(job.markers[:12]) + ")" if job.accepted or job.flying else "nothing to clean up: no write was accepted"))
        lines += list(dict.fromkeys(self.notes))
        lines += [f"[{f.severity}/{f.confidence}] {f.title}: {f.param} -> {f.url}" for f in self.findings]
        return ToolResult(findings=self.findings, lines=lines, data={
            "ran": True, "requests": self.used, "writes": self.writes, "map": rows, "left_out": self.left_out,
            "cleanup": [{"url": j.req.url, "method": j.req.method, "result": j.restored or "stopped", "markers": j.markers}
                        for j in self.jobs if j.sent], "notes": self.notes})


def report(f: Field) -> list:
    """Findings for one field."""
    def make(cid, severity, confidence, req, url, resp, evidence, **kw):
        title, cwe, refs = _INFO[cid]
        return Finding(cid, title, severity, confidence, url, evidence, method="GET", param=f.label, point="stored", request=req,
                       response=resp, cwe=cwe, references=refs, remediation=_FIXES[cid], steps=[Req(url)], **kw)

    def lower(severity, by=1):
        return SEVERITIES[max(0, SEVERITIES.index(severity) - by)]

    out = []
    if f.xss:
        plan, req, url, _, resp, shown, place, mark = f.xss[0]
        public = f.audience not in ("", "-")
        severity = "high" if public else "medium"
        notes = [f"The page shows it to {f.audience}." if public else
                 "Seen only with the writing account so far. Check whether other users see the page: if nobody does, this is "
                 "self-XSS. A second test account (--identity) answers it."]
        if plan.kind == "url":
            severity = lower(severity)
            notes.append("The victim has to follow the link.")
        blocked = xss.csp_blocks(resp, place)
        if blocked:
            severity = lower(severity)
            notes.append(f"Content-Security-Policy is likely to stop a simple payload: {blocked}.")
        repeat = len(f.xss) > 1
        out.append(make(
            "stored.xss", severity, "confirmed" if repeat else "firm", req, url, resp,
            f"{f.label} of the write is printed in {plan.context}. With {plan.template.replace(xss.MARK, mark)!r} stored, {shown}"
            + (", and again with a second marker" if repeat else "; not repeated") + ". A plain alphanumeric value stayed inert.",
            description=" ".join(notes),
            detail={"context": plan.context, "proof": shown, "audience": f.audience if public else "writer only", "csp": blocked,
                    "suggested_manual_poc": {"payload": plan.poc, "sent": False, "note": "NOT sent by RAVEN."}}))
    if f.template:
        probe, req, url, resp, rendered, controlled = f.template[-1]
        out.append(make(
            "stored.template", "high", "confirmed" if controlled else "tentative", req, url, resp,
            f"{probe.payload} stored in {f.label} is shown as {rendered}"
            + (", a first probe with other operands was evaluated too, and plain a*b was not" if controlled else "; not repeated") + ".",
            description="Only constant arithmetic was used; what the engine gives access to was not tested.",
            detail={"syntax": probe.syntax}))
    if f.formula:
        chars = [c for c, *_ in f.formula]
        _, req, url, resp = f.formula[0]
        out.append(make(
            "stored.csv_formula", "low", "confirmed" if len(chars) > 1 else "firm", req, url, resp,
            f"A value of {f.label} that starts with {' or '.join(chars)} opens its cell in the exported file unchanged, so a "
            "spreadsheet program treats it as a formula. The value written was not a working formula.",
            description="It needs someone else to open the export in a spreadsheet program and to accept its warnings.",
            detail={"characters": chars}))
    return out


def run(session, params: dict) -> ToolResult:
    reqs = parse_requests(params["request"], params.get("scheme") or "auto")
    if not session.allows_risk("state_changing"):
        text = "nothing sent: this tool writes test data, allow state_changing (--allow state-changing) and use your own test account"
        return ToolResult(data={"ran": False, "reason": text}, lines=[text])
    todo = StoredRun(session, params)
    session.partial = todo.result
    todo.run(reqs)
    return todo.result()
