"""What Auto held, as work for the operator: why it was held, what it could show, and the command that tests it.

A hunt ends with requests it must not send: forms, writes of scripts, GraphQL mutations, noisy checks. ``build`` turns each
into an entry with ready commands for Manual, the likely most valuable first. The commands hold placeholders where a session
belongs (``<session of account A>``), never a value: requests come without credentials, and ``hide`` takes out whatever of a
session is left. Nothing here sends anything; what an entry "could show" is a guess from names, not a finding.
"""
from __future__ import annotations

import json
import re
import shlex
from collections import Counter
from typing import Callable, Iterable, List, Optional
from urllib.parse import parse_qsl, urlsplit

from ..active.gqlread import graphql_path
from ..active.http import Req, is_credential
from ..active.idledger import _is_id_field, noun
from ..active.tools.authz import _ADMIN_PATH, _FREE_TEXT, _cred_field, _cred_header, _rewrite, object_ids
from .follow import _Ids, _complete
from .guard import mask

FOLDER = "next"                                 # below --out: one file per request
MAX_STEPS, MAX_TRIES = 60, 3
MAX_BODY = 20_000

_ONCE = frozenset("""coupon coupons voucher vouchers gift giftcard giftcards promo promocode discount redeem claim bonus reward rewards
withdraw withdrawal transfer vote referral trial points credit credits checkin ticket""".split())
_PERSON = frozenset("""account accounts profile profiles user users member members customer customers me settings preferences register
signup registration person employee""".split())
_TEXT = _FREE_TEXT | frozenset("text message review question answer content body feedback reply post address street city".split())
_SHARED = frozenset("product item category sku plan article page post country currency store shop tag topic template".split())      # nobody's own
_MONEY = frozenset("price amount total cost discount quantity qty currency fee subtotal".split())
PAY = "Change the price or the quantity in the file (lower, 0, negative), send it once and look at what you are asked to pay. RAVEN has no check for this."
_ABOUT_MONEY = ("logic.client-price", "logic.amount")
_LEADS = {"logic.client-price": 87, "logic.code-attempts": 80, "logic.amount": 78}       # analyzers.logic_leads, by what they are worth
_ADDRESS = frozenset("url uri webhook callback link href endpoint feed hook".split())
_RESET = re.compile(r"/[^/]*(?:forgot|reset|recover|magic)[^/]*(?:/|$)", re.I)
_LOGIN = re.compile(r"/(?:log-?in|sign-?in|auth|session|token)(?:/|$)", re.I)
_TOKENS = re.compile(r"/(?:refresh|revoke|log-?out|sign-?out)[\w-]*(?:/|$)", re.I)
_READS = re.compile(r"/[^/]*(?:search|query|filter|preview|report|lookup|find|export|calculate|validate|check)[^/]*(?:/|$)", re.I)
_UPLOAD = re.compile(r"/[^/]*(?:upload|import|attachment|avatar|photo|image|file)[^/]*(?:/|$)", re.I)
_CHAT = re.compile(r"/(?:chat|assistant|copilot|completions?|prompt|ask-?ai)(?:/|$)", re.I)


def _words(text: str) -> set:
    return {w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+", text)}


def _fields(req: Req) -> list:
    """``[(name, value), ...]`` of the body."""
    if req.body.lstrip()[:1] in ("{", "["):
        out, stack = [], []
        try:
            stack = [("", json.loads(req.body))]
        except (ValueError, RecursionError):
            return []
        while stack and len(out) < 300:
            name, node = stack.pop()
            if isinstance(node, dict):
                stack += [(str(k), v) for k, v in reversed(list(node.items()))]
            elif isinstance(node, list):
                stack += [(name, v) for v in node[:20]]
            elif name:
                out.append((name, "" if node is None else str(node)))
        return out
    if "multipart" in req.content_type:
        return [(n, "") for n in re.findall(r'name="([^"\r\n]{1,100})"', req.body[:MAX_BODY])]
    return parse_qsl(req.body[:MAX_BODY], keep_blank_values=True)


def sanitised(req: Req, ids: Optional[_Ids] = None) -> Req:
    """``req`` without a credential of anybody: placeholders stand where one belongs. Ids that a script or a form only
    gave as an example are replaced by A's own, where the hunt was given one."""
    kept = tuple((k, v) for k, v in req.headers if not (is_credential(k) or _cred_header(k, v)) and k.lower() not in ("user-agent", "referer", "origin"))
    url = (_complete(req.url, ids, sample=True)[0] or req.url) if ids else req.url

    def one(kind: str, name: str, value: str):
        if kind == "path":
            return None
        if _cred_field(name, value) or re.search(r"passw|secret|csrf|xsrf|otp", name, re.I):
            return "PUT-YOUR-" + re.sub(r"\W+", "-", name).strip("-").upper() + "-HERE"
        if ids and kind in ("json", "form", "query") and _is_id_field(name) and noun(name) and not ids.has(noun(name), value):
            return ids.pick(noun(name), {}) or None
        return None
    return _rewrite(req.with_(url=url, headers=kept), one)


def _as_file(req: Req) -> str:
    parts = [f"curl -X {req.method} {shlex.quote(req.url)}", *(f"-H {shlex.quote(f'{k}: {v}')}" for k, v in req.headers)]
    return " ".join([*parts, *([f"--data-raw {shlex.quote(req.body)}"] if req.body else [])]) + "\n"


class _Commands:
    """Command lines for one target, with the limits of the hunt and the names of the operator's headers."""

    def __init__(self, session, rules):
        self.rules, self.private = rules, bool(getattr(session, "allow_private", False))
        program = {k.lower() for k, _ in rules.headers}
        names = [k for k, _ in session.client.headers if _cred_header(k, "") and k.lower() not in program]
        login = bool(getattr(session, "login", None))
        self.a = ["--login", "<login recipe of account A>"] if login else [x for k in names or ["Cookie"] for x in ("-H", f"{k}: <{self._what(k)} of account A>")]
        label, other = next(iter(session.identities.items()), ("b", {}))
        self.b = [x for k in list(dict(other)) or names or ["Cookie"] for x in ("--identity", f"{label}={k}: <{self._what(k)} of account B>")]

    @staticmethod
    def _what(header: str) -> str:
        return "anti-CSRF token" if re.search("csrf|xsrf", header, re.I) else "session"

    def line(self, tool: str, url: str, *args: str, second: bool = False, allow: Iterable[str] = ()) -> str:
        u = urlsplit(url)
        port = f":{u.port}" if u.port and u.port not in (80, 443) else ""
        host = f"[{u.hostname}]" if ":" in (u.hostname or "") else u.hostname
        out = ["raven-active", tool, *args, "--scope", f"{host}{port}", "--rate", f"{self.rules.rate:g}"]
        out += [x for risk in allow for x in ("--allow", risk)] + (["--allow-private"] if self.private else [])
        out += [x for k, v in self.rules.headers for x in ("-H", f"{k}: {v}")]
        return shlex.join([*out, *self.a, *(self.b if second else ())])


WRITE = ("state-changing",)


def _tries(req: Req, file: str, page: str, cmd: _Commands, ledger=None) -> tuple:
    """``([(value, what it could show, command), ...], [what to do first], [what to do by hand])`` for one write request."""
    u, fields = urlsplit(req.url), [f for f in _fields(req) if not f[1].startswith("PUT-YOUR-")]
    names = {n: _words(n) for n, _ in fields}
    every, path = set().union(*names.values()) if names else set(), _words(u.path)
    out, before, hand = [], [], []
    add = lambda value, shows, *args, **kw: out.append((value, shows, cmd.line(*args, **kw)))  # noqa: E731
    have = lambda words: [n for n, w in names.items() if w & words]                           # noqa: E731

    if graphql_path(req.url):
        add(88, "objects of other accounts, data without a session, a readable schema, several tries in one request", "graphql", req.url, req.url, second=True)
        hand.append("To let Auto send the plain queries of such an endpoint by itself: raven-active auto ... --allow graphql-read")
        return out, before, hand
    if _LOGIN.search(u.path) and any(_words(n) & {"password", "pass", "pwd"} for n, _ in _fields(req)) or _TOKENS.search(u.path):
        if not _TOKENS.search(u.path):
            add(30, "injection into the login itself", "scan", req.url, "--import", file, "--tag", "sqli", "--tag", "nosqli", "--fuzz-login", allow=WRITE)
            before.append("Use an account that you can lose: a login may be locked after wrong tries.")
        else:
            hand.append("It renews or ends a session: look at it by hand in your browser.")
        return out, before, hand
    if _RESET.search(u.path):
        add(82, "a reset link that points to a host you name", "scan", req.url, "--import", file, "--check", "host.reflection", allow=WRITE)
        before.append("Put the address of your own test account into the file.")
        hand.append("Look for the token in the answer itself, and for the host of the link in the mail.")
        return out, before, hand
    if path & _ONCE or have(_ONCE):
        add(86, "one code or one balance used several times at once (race)", "race", req.url, "--request", file,
            "--limit", "1", *(("--check", page) if page else ()), allow=WRITE)
        before.append("Put in an unused value that you may use up, and that should work once.")
    slots = [s for s in object_ids(req) if s.kind != "header"]
    others = {s.value for s in slots if noun(s.name) in _SHARED or ledger is not None and "other" in ledger._given.get((noun(s.name), s.value), ())}
    if slots or _ADMIN_PATH.search(u.path):
        prove = ["--prove-writes"] if req.method in ("PUT", "PATCH") and have(_FREE_TEXT) else []
        shows = "account B " + ("uses an administrative function" if _ADMIN_PATH.search(u.path) else "changes an object of account A"
                                if req.method in ("PUT", "PATCH") else "reads or changes an object of account A through its id")
        add(45 if others and len(others) == len({s.value for s in slots}) else 90 if req.method in ("PUT", "PATCH") else 84, shows, "authz", req.url, "--requests", file, "--include-writes", *prove,
            *(x for v in dict.fromkeys(s.value for s in slots if s.value not in others) for x in ("--owner-ids", v)), allow=WRITE, second=True)
        before.append(f"The id ({', '.join(dict.fromkeys(s.value for s in slots))[:120]}) must be one of account A's own objects." if slots else
                      "Account B must have no administrator role.")
    if "multipart" in req.content_type or _UPLOAD.search(u.path) and not fields:
        ready = "multipart" in req.content_type
        add(84, "a file that the server runs, or shows as a page", "upload", req.url, "--request", file if ready else "<your captured upload>",
            allow=(*WRITE, "intrusive"))
        if not ready:
            before.append("For the upload test capture one upload in your browser: scripts do not show its body.")
    if have(_ADDRESS):
        add(83, f"the server fetches an address you name ({', '.join(have(_ADDRESS)[:3])})", "scan", req.url, "--import", file, "--tag", "ssrf",
            "--oob-server", "<your interactsh server>", allow=WRITE)
    if "xml" in req.content_type:
        add(82, "the XML parser reads files or addresses (XXE)", "scan", req.url, "--import", file, "--check", "xxe.internal_entity",
            "--check", "xxe.external_file", allow=WRITE)
    if _CHAT.search(u.path):
        add(70, "the assistant follows text of others, or hands out data", "llm", req.url, "--request", file, allow=WRITE)
        before.append("Write {{prompt}} where the message goes.")
    if fields and (path | {noun(w) for w in path}) & _PERSON:
        add(81, "a field the form does not offer is taken over, such as a role (mass assignment)", "scan", req.url, "--import", file, "--check",
            "massassign.reflected", allow=WRITE)
    elif req.method in ("PUT", "PATCH") and fields:
        add(60, "a field the form does not offer is taken over, such as a status or an owner (mass assignment)", "scan", req.url, "--import", file,
            "--check", "massassign.reflected", allow=WRITE)
    if have(_TEXT):
        add(79, f"your text comes back as markup on another page ({', '.join(have(_TEXT)[:4])})", "stored", req.url, "--request", file, "--read-urls",
            page or req.url, allow=WRITE, second=True)
    if have(_MONEY):
        hand.append(PAY)
    if fields and req.content_type == "application/x-www-form-urlencoded" and not re.search(r"PUT-YOUR-[\w-]*(?:CSRF|XSRF|TOKEN)", req.body):
        add(58, "another site can send this form for a signed-in visitor (CSRF)", "scan", req.url, "--import", file, "--check", "csrf.token", allow=WRITE)
    add(62 if _READS.search(u.path) else 40, f"injection through its {len(fields)} field(s)" if fields else "what its handler does with unexpected input", "scan", req.url,
        "--import", file, "--tag", "injection", allow=WRITE)
    return sorted(out, key=lambda t: -t[0])[:MAX_TRIES], before, hand


def _others(held: Iterable[dict], reads: List[str], cmd: _Commands, known: Callable[[str], object]) -> Iterable[dict]:
    """Entries for what was held without a request of its own: checks, tools, addresses."""
    groups: dict = {}
    for row in held:
        title, url = str(row.get("title")), next(iter(row.get("urls") or ()), "")
        m = re.match(r"Check ([\w.]+):", title)
        if m and row.get("risk") == "intrusive":
            groups.setdefault(m[1].partition(".")[0] if not m[1].endswith(".time") else "time", []).append(m[1])
        elif (m := re.match(r"Review the (mcp|grpc) endpoint", title)) and url:
            yield {"title": title, "reason": row["reason"], "url": url, "value": 74, "could_show": [f"what the {m[1]} endpoint offers, and to whom"],
                   "commands": [cmd.line(m[1], url, *(("--url", url) if m[1] == "mcp" else (url,)))]}
        elif title == "Browser tests" and reads:
            yield {"title": title, "reason": row["reason"], "url": reads[0], "value": 45, "could_show": ["script injection that only shows in a browser (DOM XSS)"],
                   "before": ["Install Chrome, Chromium or Edge."], "commands": [cmd.line("browser", reads[0], "--url", ",".join([u for u in reads if "," not in u][:5] or reads[:1]), "--mode", "domxss")]}
        elif title == "Tool oob-listen" and reads:
            yield {"title": "Blind tests with a callback server", "reason": "a callback server is yours to choose", "url": reads[0], "value": 48,
                   "could_show": ["blind SSRF, command injection and XXE"],
                   "commands": [cmd.line("scan", reads[0], *reads[:5], *(x for c in ("ssrf.oob", "cmdi.oob", "xxe.oob") for x in ("--check", c)), "--oob-server", "<your interactsh server>")]}
        elif title.startswith("Checks on ") and url:
            yield {"title": f"GET {urlsplit(url).path}", "reason": row["reason"], "url": url, "value": 34, "could_show": ["an action that a plain link starts, so that any page can start it for a victim"],
                   "before": ["It may really act: open it with an object that you can lose."], "commands": [cmd.line("scan", url, url)]}
        elif "does not answer GET" in str(row.get("reason")) and url:
            method = "PUT" if "PUT" in title and "POST" not in title else "POST"
            yield {"title": title, "reason": row["reason"], "url": url, "value": 46, "could_show": ["what fields an undocumented route takes"],
                   "commands": [cmd.line("params", url, url, "--method", method, "--body-format", "json", allow=WRITE)]}
    shown = {"time": (44, "blind SQL and command injection, seen by the delay", reads), "cache": (42, "a cache that stores a changed or private page for others", reads),
             "smuggling": (38, "front end and back end disagree on where a request ends", reads[:1])}
    for name, checks in groups.items():
        value, shows, urls = shown.get(name, (36, known(checks[0]), reads))
        if urls:
            yield {"title": f"Noisy checks: {', '.join(checks)}", "reason": "risk class intrusive is yours to start", "url": urls[0], "value": value, "could_show": [shows],
                   "commands": [cmd.line("scan", urls[0], *urls[:5], *(x for c in checks for x in ("--check", c)), allow=("intrusive",))]}


def build(held: List[dict], writes: List[Req], reads: List[str], session, rules, ledger=None, pages: Optional[dict] = None,
          hide: Callable = lambda value: value, known: Callable[[str], object] = str, leads: Iterable[dict] = ()) -> List[dict]:
    """Entries, the most promising first. ``writes``: requests of the surface that were not sent; ``reads``: addresses worth a noisy
    check; ``pages``: address of a form -> page it stands on; ``leads``: ``logic.*`` signals about the writes."""
    cmd, ids, out = _Commands(session, rules), _Ids(ledger) if ledger is not None else None, []
    reads = [u for u in reads if mask(u) == u]              # an address with a token in it is not written down
    why = {(str(h.get("title")).partition(" ")[0], u.partition("?")[0]): h["reason"] for h in held for u in h.get("urls") or ()}
    more = Counter(r.url.partition("?")[0] for r in writes if graphql_path(r.url))
    told: dict = {}
    for row in leads:
        for url in row.get("urls") or ():
            told.setdefault((row.get("method"), url), []).append(row)
    for req in writes[:500]:
        here = req.url.partition("?")[0]
        if here in more:                                # one review covers the endpoint, however many operations were captured
            if (count := more[here]) < 0:
                continue
            more[here] = -1
        clean = sanitised(req, ids)
        u = urlsplit(clean.url)
        slug = re.sub(r"[^a-z0-9]+", "-", f"{clean.method}-{u.path}".lower()).strip("-")[:60]
        page = (pages or {}).get(req.url.partition("?")[0], "")
        tries, before, hand = _tries(clean, "{file}", page if mask(page) == page else "", cmd, ledger)
        ideas = told.get((req.method, req.url), ())
        if any(row["kind"] in _ABOUT_MONEY for row in ideas):
            hand = [h for h in hand if h != PAY]
        hand = [*(f"{row['title']} ({row['location']}): {'; '.join(row['detail']['try_by_hand'])}." for row in ideas), *hand]
        if not any(" authz " in t[2] for t in tries):
            before = [b for b in before if not b.startswith(("The id (", "Account B must"))]
        if "PUT-YOUR-" in clean.url + clean.body:
            before.append("Replace what reads PUT-YOUR-...-HERE in the file with the value your browser sends now (authz fetches a missing anti-CSRF token itself).")
        if here in more and count > 1:
            hand = [*hand, f"{count} different operations were seen here; the file holds the first. Replay the others from your browser or the recording proxy."]
        if not tries and not hand:
            continue
        out.append({"title": f"{clean.method} {u.path or '/'}", "reason": why.get((req.method, req.url.partition("?")[0]), "a request that may write data: yours to start"),
                    "url": clean.url, "method": clean.method, "value": max([t[0] for t in tries] + [76 if h == PAY else 20 for h in hand] + [_LEADS.get(row["kind"], 0) for row in ideas]), "could_show": [t[1] for t in tries], "commands": [t[2] for t in tries],
                    "before": before, "by_hand": hand, "slug": slug, "request": _as_file(clean) if len(clean.body) <= MAX_BODY else ""})
    out += _others(held, reads, cmd, known)
    out.sort(key=lambda s: -s["value"])
    steps = []
    for number, step in enumerate(out[:MAX_STEPS], 1):
        slug = step.pop("slug", "")
        if step.get("request"):
            step["file"] = f"{FOLDER}/{number:02d}-{slug}.txt"
            step["commands"] = [c.replace("'{file}'", "{file}").replace("{file}", step["file"]) for c in step["commands"]]
        elif slug:
            step["commands"] = []
            step.pop("request")
            step["by_hand"] = [*step["by_hand"], "Its body is too large for this list: capture it again."]
        steps.append(hide(step))
    return steps


def place(steps: List[dict], folder) -> List[dict]:
    """The commands with the files below ``folder``, so that they run from where the hunt was started."""
    for s in steps:
        if s.get("file"):
            path = shlex.quote(str(folder / s["file"]))
            s["commands"] = [c.replace(s["file"], path) for c in s["commands"]]
    return steps
