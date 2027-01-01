"""Race a limited action (coupon, invitation, withdrawal, vote) or a pair of actions (apply coupon + check out) on your
own test account: does sending the requests at the same moment give a result that sending them one by one cannot give?

``--request`` is a text file with a raw HTTP request, a curl command, or any format the scanner imports. Lines that start
with ``###`` separate *equivalent* requests, each with its own unused coupon, invitation or account. ``###+`` joins
*different* requests to one group that is released together::

    POST /cart/coupon ...       first group: coupon and check-out of test account or cart 1
    ###+
    POST /checkout ...
    ###
    POST /cart/coupon ...       second group: the same two actions with unused data
    ###+
    POST /checkout ...

A raw request that does not name its scheme gets it from its Origin or Referer, from another URL with the same host and
port in the file, or from ``--scheme``; otherwise https (http for a loopback address).

One request, many copies
    1. Control: the request is sent one at a time until three answers in a row are the same refusal. The answers
       before it are the successes the limit allows. No visible limit, no verdict.
    2. Each round releases ``count`` copies of an unused request together (last-byte synchronisation, HTTP/1.1).
    3. Answers are grouped by status and normalised body. Only groups that look exactly like the control's successes
       are counted; unknown answers are listed, never counted.
    4. ``race.limit_overrun`` is reported when a round has more successes than the control allowed: ``firm`` after one such
       round, ``confirmed`` after two. It stays ``tentative`` (medium) when every success names the same new object (an
       idempotent endpoint repeating one answer) or only says that the work was accepted for later.

Only one unused coupon?
    The control would use it up. Say how often the value may be used with ``--limit`` (1 = single use): then the race goes
    first and single copies after it show the refusal. Without that the race still goes first, but the result is only
    "inconclusive": the answers alone cannot tell ten allowed uses from ten that slipped through.

Groups of different requests
    1. Controls: one group in file order, one in reverse order, one request after the other.
    2. Each round releases one group together, one copy of every member.
    3. ``race.multi_endpoint`` is reported when a round ends as no order of single requests does. With ``--check URL`` that is
       judged by the *change* of your own state (read before and after, self-changing parts left out); without it only
       when at least two members got the answer that is otherwise reserved for whoever comes first.
    4. The first control is repeated at the end. If the same order gives another result now, nothing is reported.
    This takes 4 unused groups (5 to confirm), or ``--reusable`` when the same requests work again and again.
    ``--limit N`` works here too: at most N members of a group may succeed.

Requests: at most ``count`` for the control plus ``count + 1`` per round (default 32, maximum 185); groups have at most
6 members. This is a write test. It runs only with ``state_changing`` allowed.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from itertools import islice, permutations
from urllib.parse import urlsplit

from ..compare import normalise
from ..http import Req, Resp, is_credential
from ..model import Finding, insertion_points
from ..raw import MAX_RACE
from ..seeds import detect, parse
from ..session import Param, ToolResult
from ..statediff import change, describe, facts, moved
from .authz import strip_credentials

NAME = "race"
HELP = "race condition test of a limited action, or of several actions together, on your own account (writes data)"
SCHEME = Param("scheme", "scheme of raw requests that do not name one", kind="choice", default="auto", choices=("auto", "http", "https"))
PARAMS = (
    Param("request", "raw HTTP request, curl command or importable file; '###' lines separate several, '###+' joins different "
          "requests to one group", kind="text", required=True, file=True),
    Param("count", f"copies released together (3 to {MAX_RACE}); a group is sent once per round", kind="int", default=10),
    Param("rounds", "parallel groups (1 to 5)", kind="int", default=2),
    Param("baseline", "send the sequential control first (without it nothing can be reported)", kind="bool", default=True),
    Param("limit", "how many may succeed, if you know it (1 = single use): one unused value is enough then", kind="int", default=0),
    Param("check", "URL (GET) that shows the state of your account, read before and after a group of different requests"),
    Param("reusable", "the same requests work again and again, nothing in them is used up", kind="bool", default=False),
    SCHEME,
)
REFUSALS = 3                # equal refusals in a row that end the control
MAX_MEMBERS = 6
MAX_ORDERS = 6              # sequential orders tried for one group
PAUSE, IDLE, LATE = 0.25, 1.1, 1.0      # seconds: between two reads of the state, to see a clock tick, for work that ends late
_REQUEST_LINE = re.compile(r"[A-Z]{3,20} \S+ HTTP/\d")
_NEVER_LEFT = re.compile(r"^wrong scheme|ConnectionRefused|^DNS\b|gaierror|No route to host|Network is unreachable|WRONG_VERSION_NUMBER|"
                         r"RECORD_LAYER_FAILURE|CERTIFICATE_VERIFY_FAILED|HANDSHAKE_FAILURE|does not offer HTTP/2", re.I)
VERIFY = ("Look at the real state (balance, order list, number of redemptions): the answers alone do not prove that the action "
          "was applied more than once, an idempotent server may repeat its success message.")


# ── the request file ─────────────────────────────────────────────────────────

def parse_groups(text: str, scheme: str = "auto") -> list:
    """Groups of requests in the file, in order: ``###`` starts a new one, ``###+`` adds to the current one. A block
    that holds several requests itself (HAR, URL list) gives one group each. ``ValueError`` when there is none."""
    parts = re.split(r"(?m)^(###.*)$", text)
    blocks = [("", parts[0]), *zip(parts[1::2], parts[2::2])]
    found = []                                  # (joins the group before it, block or requests)
    for mark, block in blocks:
        block = block.strip("\r\n").lstrip()
        if block.strip():
            reqs = None if _REQUEST_LINE.match(block) else parse(block, "curl") if detect(block) == "curl" else parse(block)
            found.append((bool(re.match(r"###\s*\+", mark)) and bool(found), block if reqs is None else reqs))
    known = {urlsplit(r.url).netloc.lower(): urlsplit(r.url).scheme for _, b in found if isinstance(b, list) for r in b}
    for _, block in found:
        m = re.match(r"[A-Z]+ (https?)://([^/\s?#]+)", block) if isinstance(block, str) else None
        if m:
            known[m[2].lower()] = m[1]
    out: list = []
    for joined, block in found:
        reqs = [_raw(block, scheme, known)] if isinstance(block, str) else block
        if joined and reqs:
            out[-1] += reqs
        else:
            out += [[r] for r in reqs]
    if not out:
        raise ValueError("no request found: give a raw HTTP request, a curl command or an importable file")
    return out


def parse_requests(text: str, scheme: str = "auto") -> list:
    """Requests in the file, in order, whatever separates them. Raises ``ValueError`` when there is none."""
    return [r for group in parse_groups(text, scheme) for r in group]


def _raw(block: str, scheme: str, known: dict) -> Req:
    from ...reqlab.http_raw import body_text, parse_request
    r = parse_request(block, default_scheme=_scheme(block, known) if scheme == "auto" else scheme)
    if not r.url:
        raise ValueError("the raw request has no Host header")
    skip = {"host", "content-length", "connection", "transfer-encoding", "accept-encoding"}
    headers = tuple((k, v) for k, v in r.headers if k.lower() not in skip)
    return Req(r.url, r.method, headers, body_text(r.headers, r.body).rstrip("\r\n"))


def _scheme(block: str, known: dict) -> str:
    """Scheme of a raw request with an origin-form target. Evidence counts only for a host with a port: one port speaks one
    protocol, while a bare host may serve both, and then a session must not go out in clear text on a guess."""
    head = re.split(r"\r?\n\r?\n", block, maxsplit=1)[0]
    m = re.search(r"(?im)^host:[ \t]*(\S+)", head)
    host = m[1].lower() if m else ""
    name, _, port = host.rpartition(":")
    if not name or not port.isdigit():
        name, port = host, ""
    if port in ("80", "443"):
        return "http" if port == "80" else "https"
    if port:
        for url in re.findall(r"(?im)^(?:origin|referer):[ \t]*(https?://[^/\s?#]+)", head):
            if urlsplit(url).netloc.lower() == host:
                return urlsplit(url).scheme
        if host in known:
            return known[host]
    return "http" if re.fullmatch(r"localhost|127(?:\.\d{1,3}){3}|\[::1\]", name) else "https"


def never_left(resp: Resp) -> bool:
    """True when the request certainly did not reach the application: no connection, or refused on this side."""
    return not resp.ok and (resp.blocked or bool(_NEVER_LEFT.search(resp.error)))


def no_connection(req: Req, resp: Resp) -> str:
    """What to tell the operator then."""
    u = urlsplit(req.url)
    other = {"https": "http", "http": "https"}[u.scheme]
    return (f"nothing was tested, no request reached {u.scheme}://{u.netloc} ({resp.error[:160]})"
            + ("" if resp.blocked or resp.error.startswith("DNS") else f". Is it {other}? Then repeat with scheme={other}"))


# ── one request, many copies ─────────────────────────────────────────────────

def outcome(req: Req, resp: Resp) -> tuple:
    """Group key of an answer: status and body without numbers, ids and the request's own values."""
    if not resp.ok:
        return (0, resp.error.split(":")[0][:60])
    own = [p.value for p in insertion_points(req) if len(p.value) >= 3]
    text = re.sub(r"\d+", "#", normalise(resp.body, own) + "|" + normalise(resp.header("location"), own))
    return (resp.status, hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:12])


def _good(key: tuple) -> bool:
    return 200 <= key[0] < 400


@dataclass
class Control:
    """What the limit allows when requests come one by one."""

    outcomes: list = field(default_factory=list)
    lost: str = ""              # why no request reached the server

    @property
    def refusals(self) -> int:
        """Length of the run of equal answers at the end."""
        n = 0
        while n < len(self.outcomes) and self.outcomes[-1 - n] == self.outcomes[-1]:
            n += 1
        return n

    @property
    def allowed(self) -> int:
        return len(self.outcomes) - self.refusals

    @property
    def success(self) -> set:
        return set(self.outcomes[:self.allowed])

    @property
    def limited(self) -> bool:
        """Successes first, then the same definite refusal to the end."""
        return (self.allowed > 0 and self.refusals >= 2 and 0 < self.outcomes[-1][0] < 500
                and self.outcomes[-1] not in self.success and all(map(_good, self.success)))


def sequential(session, req: Req, count: int) -> Control:
    control = Control()
    for _ in range(count):
        resp = session.send(req)
        control.outcomes.append(outcome(req, resp))
        if never_left(resp):
            control.lost = no_connection(req, resp)
            break
        if control.allowed and control.refusals >= REFUSALS:
            break
    return control


def groups(req: Req, responses: list) -> list:
    """Answers grouped by outcome, largest group first."""
    rows: dict = {}
    for resp in responses:
        key = outcome(req, resp)
        row = rows.setdefault(key, {"key": key, "status": resp.status, "count": 0,
                                    "sample": resp.snippet() if resp.ok else resp.error[:160]})
        row["count"] += 1
    return sorted(rows.values(), key=lambda r: -r["count"])


_RECEIPT = re.compile(r"id|uuid|guid|number|no|ref|reference|order|receipt|confirmation|transaction|payment|redemption", re.I)
_LATER = re.compile(r"\b(?:queued|pending|processing|accepted|in progress|scheduled)\b", re.I)


def _receipts(resp: Resp, sent: str) -> frozenset:
    """Ids of new objects in one answer: id-like keys whose value was not part of the request."""
    try:
        todo, out = [json.loads(resp.body[:200_000])], set()
    except (ValueError, RecursionError):
        return frozenset()
    for node in todo:
        if isinstance(node, dict):
            for key, value in node.items():
                last = re.findall(r"[A-Z]?[a-z]+|[A-Z]+", str(key))[-1:]
                if isinstance(value, (dict, list)):
                    todo.append(value)
                elif last and _RECEIPT.fullmatch(last[0]) and isinstance(value, (str, int)) and not isinstance(value, bool) \
                        and str(value) and str(value) not in sent:
                    out.add((str(key), str(value)))
        elif isinstance(node, list):
            todo += node[:20]
        if len(todo) > 500:
            break
    return frozenset(out)


def _later(wins: list) -> str:
    return "the successes only say that the work was accepted for later, so the limit may still be applied afterwards" \
        if all(r.status == 202 or _LATER.search(r.body[:2000]) for r in wins) else ""


def _doubt(req: Req, wins: list) -> str:
    """Why many equal successes may still be one action, or ""."""
    if _later(wins):
        return _later(wins)
    sent = req.url + " " + req.body
    ids = {_receipts(r, sent) for r in wins}
    if len(ids) == 1 and next(iter(ids)):
        return "every success names the same object (" + ", ".join(sorted({k for k, _ in next(iter(ids))})[:4]) \
            + "), which is what an idempotent endpoint does when it repeats its answer"
    return ""


def _shown(req: Req) -> Req:
    """The request for the report: credential headers and token-like fields are placeholders or left out."""
    out = strip_credentials(req)
    kept = {k.lower() for k, _ in out.headers}
    for k, _ in req.headers:
        if k.lower() not in kept:
            out = out.with_header(k, f"<your {k.lower()}>")
    return out


def _refuse(text: str) -> ToolResult:
    return ToolResult(data={"ran": False, "reason": text}, lines=[text])


@dataclass
class Overrun:
    """One round with more successes than allowed."""

    reqs: list
    won: int
    resp: Resp
    doubt: str


@dataclass
class Run:
    """State of one run; ``result`` can be built at any time."""

    data: dict
    count: int
    lines: list = field(default_factory=list)
    allowed: int = 0
    basis: str = ""                             # how the limit is known: a sentence for the report
    overruns: list = field(default_factory=list)

    def add_round(self, fresh: bool, rows: list, won) -> None:
        number = len(self.data["rounds"]) + 1
        self.data["rounds"].append({"round": number, "fresh_request": fresh, "successes": won,
                                    "groups": [{k: v for k, v in r.items() if k != "key"} for r in rows]})
        self.lines.append(f"round {number}: " + ", ".join(f"{r['count']} x {r['status'] or 'no answer'}" for r in rows)
                          + (f"; {won} like the control's success" if won is not None and self.data["control"] else ""))

    def result(self) -> ToolResult:
        data, lines = {**self.data, "overrun_rounds": len(self.overruns)}, list(self.lines)
        if not self.overruns:
            if self.basis and data["rounds"]:
                lines.append("no round got more successes than allowed: no race seen with this timing (not a proof that there is none)")
            return ToolResult(data=data, lines=lines)
        # A round without doubt decides; its successes named different objects.
        best = max(self.overruns, key=lambda o: (not o.doubt, o.won))
        clear, doubt, shown = sum(not o.doubt for o in self.overruns), best.doubt, [_shown(r) for r in best.reqs]
        size = self.count if len(shown) == 1 else len(shown)
        if doubt:
            lines.append("careful: " + doubt)
        lines += [f"request (send {size} at once, each test with an unused coupon/account): {r.to_curl()}" for r in shown]
        lines.append("to verify: " + VERIFY)
        return ToolResult(data=data, lines=lines, findings=[Finding(
            check_id="race.limit_overrun", title="Race condition: a limit can be exceeded with simultaneous requests",
            severity="medium" if doubt else "high", confidence="tentative" if doubt else "confirmed" if clear > 1 else "firm",
            url=shown[0].url, method=shown[0].method,
            evidence=f"{self.basis} {size} at once: {best.won} answers "
                     f"equal to the success. Seen in {len(self.overruns)} of {len(data['rounds'])} round(s)."
                     + (f" Doubt: {doubt}." if doubt else ""),
            request=shown[0], response=best.resp, cwe="CWE-362", steps=shown[1:],
            description="The limit is checked and used in separate steps, so requests that arrive together pass the check before "
                        "any of them has been recorded. " + VERIFY, remediation=_FIX, references=_REFERENCES,
            detail={"allowed_one_by_one": self.allowed, "parallel_successes": [o.won for o in self.overruns], "group_size": size})])


_FIX = ("Make check and use one atomic step: a unique constraint, a conditional UPDATE, a row lock or an "
        "idempotency key checked inside the same transaction.")
_REFERENCES = ("https://portswigger.net/web-security/race-conditions", "https://cwe.mitre.org/data/definitions/362.html")


def run(session, params) -> ToolResult:
    found, count, rounds = parse_groups(params["request"], params.get("scheme") or "auto"), params["count"], params["rounds"]
    limit, check, size = params.get("limit") or 0, params.get("check") or "", len(found[0])
    if not 3 <= count <= MAX_RACE or not 1 <= rounds <= 5:
        raise ValueError(f"count must be 3 to {MAX_RACE} and rounds 1 to 5")
    if size > MAX_MEMBERS:
        raise ValueError(f"a group has at most {MAX_MEMBERS} different requests")
    if any([r.method for r in g] != [r.method for r in found[0]] for g in found):
        raise ValueError("every group needs the same requests in the same order, each time with unused data (### between groups, "
                         "###+ between the requests of one group)")
    if not 0 <= limit < (size if size > 1 else count):
        raise ValueError("limit must be smaller than the number of requests released together")
    if not session.allows_risk("state_changing"):
        return _refuse("nothing sent: a race is a write test, allow state_changing (--allow state-changing) and use your own account")
    if session.raw_send is None:
        return _refuse("nothing sent: the race tool is not available here (no raw sender)")
    for url in [r.url for g in found for r in g] + ([check] if check else []):
        if not session.client.allows(url):
            return _refuse(f"nothing sent: outside the engagement scope: {url}"[:300])
    data = {"ran": True, "requests_in_file": len(found), "count": count, "control": None, "rounds": []}
    if limit:
        return _race_first(session, found, Run(data, count), rounds, limit, params.get("reusable"))
    if size > 1:
        return Groups(session, found, check, bool(params.get("reusable")), data).run(rounds)
    if check:
        data["note"] = "check is used for groups of different requests only"
    if params["baseline"] and len(found) == 1 and not params.get("reusable"):
        return _race_first(session, found, Run(data, count), 1, 0, False)
    return _copies(session, [g[0] for g in found], Run(data, count), rounds, params["baseline"], params.get("reusable"))


def _copies(session, reqs: list, state: Run, rounds: int, baseline: bool, reusable: bool) -> ToolResult:
    """Control first, then groups of copies, each with a request that was not used before."""
    session.partial = state.result
    control, queue, lines = None, list(reqs), state.lines
    if baseline:
        control = sequential(session, queue.pop(0), state.count)
        state.data["control"] = {"sent": len(control.outcomes), "allowed": control.allowed if control.limited else None,
                                 "statuses": [s for s, _ in control.outcomes], "limit_seen": control.limited}
        if control.lost:
            return _refuse(control.lost)
        if not control.limited:
            lines.append("control: no success followed by refusals when the requests came one by one (statuses "
                         + " ".join(str(s) for s, _ in control.outcomes) + "). Either there is no limit here or it was already "
                         "used up; no parallel group was sent")
            return state.result()
        state.allowed = control.allowed
        state.basis = f"One by one: {control.allowed} success(es), then refused ({control.outcomes[-1][0]})."
        lines.append(f"control: {control.allowed} success(es), then refused, one request at a time")
    for number in range(1, rounds + 1):
        fresh = bool(queue)
        if not fresh and (baseline and not reusable):
            lines.append(f"round {number} not sent: no unused request is left in the file. Add one with an unused coupon/account, "
                         "separated by a ### line")
            break
        req = queue.pop(0) if fresh else reqs[-1]
        responses = session.raw_send.race([req] * state.count)
        rows = groups(req, responses)
        if all(map(never_left, responses)):
            lines.append(no_connection(req, responses[0]))
            break
        won = sum(r["count"] for r in rows if r["key"] in control.success) if control else None
        state.add_round(fresh, rows, won)
        if control and won > control.allowed:
            wins = [r for r in responses if outcome(req, r) in control.success]
            state.overruns.append(Overrun([req], won, wins[0], _doubt(req, wins)))
        elif not fresh and won == 0:
            lines.append("inconclusive: the limit was already used up, so the request is not reusable")
            break
    if control is None:
        lines.append("no control was sent, so nothing is reported: compare the groups with what the limit should allow")
    return state.result()


def _race_first(session, found: list, state: Run, rounds: int, limit: int, reusable: bool) -> ToolResult:
    """The group goes out while the value is unused; single requests after it show what a refusal looks like.
    ``limit`` 0: the operator did not say how often the action is allowed, so there is no verdict."""
    session.partial = state.result
    lines, size = state.lines, len(found[0])
    state.allowed = limit
    for number in range(rounds):
        if number >= len(found) and not reusable:
            break
        group = found[min(number, len(found) - 1)]
        responses = session.raw_send.race(group if size > 1 else group * state.count)
        if all(map(never_left, responses)):
            if not state.data["rounds"]:
                return _refuse(no_connection(group[0], responses[0]))
            break
        owners = group if size > 1 else group * state.count
        keys = [outcome(q, r) for q, r in zip(owners, responses)]
        # Afterwards: the same refusal three times (twice per member) or the limit was not reached.
        tails = {q: [outcome(q, session.send(q)) for _ in range(REFUSALS if size == 1 else 2)] for q in dict.fromkeys(group)}
        refused = {q: t[0] for q, t in tails.items() if len(set(t)) == 1 and 0 < t[0][0] < 500}
        wins = [i for i, (q, k) in enumerate(zip(owners, keys)) if _good(k) and q in refused and k != refused[q]]
        kinds = {keys[i] for i in wins} if size == 1 else set()
        if len(kinds) > 1:                      # several kinds of "yes": only the most frequent one is counted
            top = max(kinds, key=lambda k: sum(keys[i] == k for i in wins))
            wins = [i for i in wins if keys[i] == top]
        rows = groups(group[0], responses) if size == 1 else [
            {"key": k, "status": r.status, "count": 1, "sample": r.snippet() if r.ok else r.error[:160]} for k, r in zip(keys, responses)]
        state.add_round(number < len(found), rows, len(wins))
        statuses = " ".join(str(k[0]) for t in tails.values() for k in t)
        if not refused or not wins and size == 1:
            lines.append(f"inconclusive: after the group single requests were answered {statuses}, which is not a clear refusal that "
                         "differs from the group's answers. The limit was not reached, was already used up, or does not exist")
            break
        status = next(iter(refused.values()))[0]
        if not limit and len(wins) < 2:
            lines.append(f"one success in the group, then refused ({status}): no race seen with this timing (not a proof that there is none)")
            break
        if not limit:
            lines.append(f"inconclusive: {len(wins)} of {len(responses)} got the same success together, and every single request after "
                         f"that was refused ({status}). One unused value cannot show how often the limit allows it. If it may be used "
                         "only once, this is a race: look at the real state. To have it judged, repeat with limit=1 and an unused "
                         "value, or put several unused values in the file, separated by ### lines")
            break
        state.basis = f"Allowed: {limit} success(es), as you said. Single requests after the group were refused ({status})."
        lines.append(f"after the group: single requests refused ({statuses}); {len(wins)} success(es) in the group, {limit} allowed")
        if len(wins) > limit:
            won = [responses[i] for i in wins]
            doubt = (_doubt(group[0], won) if size == 1 else _later(won)) or (
                "the group got more than one kind of success, and without a control it is not known which of them is the real one"
                if len(kinds) > 1 else "")
            state.overruns.append(Overrun(group, len(wins), won[0], doubt))
    return state.result()


# ── groups of different requests ─────────────────────────────────────────────

@dataclass
class Trial:
    """One group, sent in ``order`` (member numbers) or together (``order`` empty)."""

    order: tuple
    answers: tuple                      # outcome of every member, in file order
    responses: list
    reqs: list = field(default_factory=list)
    before: object = None               # facts of the state page; None = not read
    after: object = None

    @property
    def measured(self) -> bool:
        return self.before is not None and self.after is not None


class State:
    """The operator's own state page, read before and after every group."""

    def __init__(self, session, url: str):
        self.s, self.url, self.noise, self.trouble, self.idle = session, url, set(), "", False

    def read(self, group: list):
        """Facts on the page, seen with the session of ``group``; None when it does not answer."""
        # The session of the captured request goes only to the origin it was captured at.
        own = tuple(h for h in group[0].headers if is_credential(h[0])) if _origin(self.url) == _origin(group[0].url) else ()
        resp = self.s.send(Req(self.url, headers=own))
        if not resp.ok or not 200 <= resp.status < 300:
            self.trouble = self.trouble or f"the state page answered {resp.status or resp.error[:80]}, so the state was not compared"
            return None
        return facts(resp, [p.value for r in group for p in insertion_points(r)])

    def settled(self, group: list, learn: bool = False):
        """The page once two reads agree. ``learn``: nothing happened in between, so what differs changes by itself."""
        last = self.read(group)
        for _ in range(1 if learn else 3):
            if last is None or self.s.client.stop.wait(PAUSE):
                return last
            new = self.read(group)
            if new is None:
                return None
            differs = moved(last, new) - self.noise
            last = new
            if learn:
                self.noise |= differs
            elif not differs:
                return last
        return last

    def watch_idle(self, group: list) -> None:
        """Three reads over more than a second: a clock on the page must not look like an effect."""
        self.idle = True
        for wait in (0.0, IDLE):
            self.s.client.stop.wait(wait)
            self.settled(group, learn=True)


def _origin(url: str) -> tuple:
    u = urlsplit(url)
    return u.scheme, u.netloc.lower()


class Groups:
    """Sequential orders against simultaneous release."""

    def __init__(self, session, found: list, check: str, reusable: bool, data: dict):
        self.s, self.pool, self.reusable, self.data = session, list(found), reusable, data
        self.size, self.first = len(found[0]), found[0]
        self.state = State(session, check) if check else None
        self.controls, self.rounds, self.lines, self.reason = [], [], [], ""
        self.closing = None
        same = [self.first.index(r) for r in self.first]                # equal members are interchangeable
        seen, self.orders = set(), []
        ahead = tuple(range(self.size))
        for order in (ahead, ahead[::-1], *islice(permutations(ahead), 1, 720)):
            kind = tuple(same[i] for i in order)
            if kind not in seen:
                seen.add(kind)
                self.orders.append(order)
        data.update(members=[f"{r.method} {strip_credentials(r).url}" for r in self.first], controls=[], count=self.size)

    # -- sending
    def take(self):
        if self.pool:
            return self.pool.pop(0) if not self.reusable or len(self.pool) > 1 else self.pool[0]
        return None

    def trial(self, group: list, order: tuple = ()) -> Trial:
        if self.state and not self.state.idle:
            self.state.watch_idle(group)
        before = self.state.settled(group, learn=True) if self.state else None
        if order:
            got = {i: self.s.send(group[i]) for i in order}
            responses = [got[i] for i in range(self.size)]
        else:
            responses = self.s.raw_send.race(group)
        t = Trial(order, tuple(outcome(q, r) for q, r in zip(group, responses)), responses, reqs=group, before=before)
        if all(map(never_left, responses)):
            raise _Lost(no_connection(group[0], responses[0]))
        self.measure(t)
        return t

    def measure(self, t: Trial) -> None:
        if t.before is not None:
            t.after = self.state.settled(t.reqs)

    def moved_by(self, t: Trial) -> dict:
        """Computed late, with all the noise known by then."""
        return change(t.before, t.after, self.state.noise)

    # -- judging
    def known(self, t: Trial) -> bool:
        """Every member got an answer that it also gets one by one (a 500 or "busy" says nothing)."""
        return all(t.answers[i] in {c.answers[i] for c in self.controls} for i in range(self.size))

    def both_first(self, t: Trial) -> int:
        """How many members got the success that only whoever comes first gets one by one."""
        if t.answers in [c.answers for c in self.controls]:
            return 0
        n = 0
        for i in range(self.size):
            first = {c.answers[i] for c in self.controls if c.order[0] == i}
            later = {c.answers[i] for c in self.controls if c.order[0] != i}
            n += bool(first and later) and t.answers[i] in first - later and _good(t.answers[i])
        return n

    def usable_state(self) -> bool:
        """The page reacted to at least one control; otherwise it shows something else."""
        return bool(self.state) and all(c.measured for c in self.controls) and any(self.moved_by(c) for c in self.controls)

    def new_state(self, t: Trial) -> bool:
        return bool(t.measured) and self.moved_by(t) not in [self.moved_by(c) for c in self.controls]

    def strange(self, t: Trial) -> bool:
        """The outcome that no sequential order gave."""
        if not self.known(t):
            return False
        return self.new_state(t) if self.usable_state() else self.both_first(t) >= 2

    # -- the run
    def run(self, rounds: int) -> ToolResult:
        self.s.partial = self.result
        if len(self.pool) < 3 and not self.reusable:
            self.reason = (f"inconclusive, nothing sent: {len(self.pool)} group(s) in the file, but the test needs one for each order of "
                           "single requests and one for the race, and each is used up by it. Add groups with unused data (4, or 5 to "
                           "confirm), separated by ### lines; or set reusable if the same requests work again and again; or set limit if "
                           "you know how many of them may succeed together")
            return self.result()
        try:
            self.sequence(self.orders[0])
            if len(self.orders) > 1:
                self.sequence(self.orders[1])
            spare = rounds if self.reusable else min(rounds, max(1, len(self.pool) - 1))
            for _ in range(spare):
                self.rounds.append(self.trial(self.take()))
                self.recheck(self.rounds[-1])
            if any(map(self.strange, self.rounds)):
                self.confirm()
        except _Lost as exc:
            self.reason = str(exc)
        return self.result()

    def sequence(self, order: tuple) -> bool:
        group = self.take()
        if group is None:
            return False
        self.controls.append(self.trial(group, order))
        return True

    def recheck(self, t: Trial) -> None:
        """Work that finishes late must not look like a third outcome: read the state once more after a pause."""
        if t.measured and self.new_state(t):
            self.s.client.stop.wait(LATE)
            self.measure(t)

    def confirm(self) -> None:
        """Something new was seen. Repeat the first control, then try the orders that were left out."""
        group = self.take()
        if group is not None:
            self.closing = again = self.trial(group, self.orders[0])
            if again.measured and self.controls[0].measured:        # the same order twice: what differs means nothing
                a, b = self.moved_by(self.controls[0]), self.moved_by(again)
                self.state.noise |= {k for k in a.keys() | b.keys() if a.get(k) != b.get(k)}
            if again.answers != self.controls[0].answers:
                self.reason = ("inconclusive: the first control was repeated at the end and got other answers, so the groups are not "
                               "equivalent or something else changed meanwhile")
                return
        for order in self.orders[2:MAX_ORDERS]:
            if not any(map(self.strange, self.rounds)) or not self.sequence(order):
                break

    def result(self) -> ToolResult:
        data, lines = dict(self.data), list(self.lines)
        useful = self.usable_state() if self.controls else False

        def row(t):
            out = {"statuses": [r.status for r in t.responses], **({"order": [i + 1 for i in t.order]} if t.order else {})}
            return {**out, **({"state_change": describe(self.moved_by(t))} if t.measured else {})}
        data["controls"], data["rounds"] = [row(c) for c in self.controls], [row(t) for t in self.rounds]
        for c, r in zip(self.controls, data["controls"]):
            lines.append("one by one, order " + " ".join(map(str, r["order"])) + ": " + " ".join(f"{s or '-'}" for s in r["statuses"])
                         + (f"; state: {r['state_change']}" if c.measured else ""))
        for n, (t, r) in enumerate(zip(self.rounds, data["rounds"]), 1):
            r["new_outcome"] = self.strange(t)
            lines.append(f"round {n}, together: " + " ".join(f"{s or '-'}" for s in r["statuses"])
                         + (f"; state: {r['state_change']}" if t.measured else "") + ("" if self.known(t) else
                            "; not judged, a member got an answer that no control shows"))
        if self.state and self.controls and not useful:
            lines.append(self.state.trouble or "the state page did not change in any control, so it does not show this action; judged by "
                         "the answers only")
        hits = [t for t in self.rounds if self.strange(t)] if not self.reason else []
        data["verdict"] = "race" if hits else "inconclusive" if self.reason or not self.rounds else "no race seen"
        if self.reason:
            return ToolResult(data={**data, "ran": bool(self.controls), "reason": self.reason}, lines=[*lines, self.reason])
        if not hits:
            if self.rounds:
                if useful and any(self.both_first(t) >= 2 for t in self.rounds):
                    lines.append("the answers look like a race, but the state is what one order of single requests gives: probably an "
                                 "answer without effect")
                lines.append("no round ended differently from single requests: no race seen with this timing (not a proof that there is none)")
            return ToolResult(data=data, lines=lines)
        finding = self.report(hits, useful, data)
        lines += [f"request {i + 1} (send all {self.size} at once, with unused data): {r.to_curl()}"
                  for i, r in enumerate([finding.request, *finding.steps])]
        lines += [f"not tested: {text}" for text in finding.detail["not_tested"]] + ["to verify: " + VERIFY]
        return ToolResult(data=data, lines=lines, findings=[finding])

    def report(self, hits: list, useful: bool, data: dict) -> Finding:
        best = hits[0]
        tried = {c.order for c in self.controls}
        missing, answers = [o for o in self.orders if o not in tried], max(self.both_first(t) for t in hits)
        open_, doubt = [], "" if useful else _later(best.responses)
        if missing:
            open_.append(f"{len(missing)} other order(s) of single requests, which might give the same result")
        if self.closing is None:
            open_.append("whether the first control gives the same result again (no unused group was left)")
        if not useful:
            open_.append("the real state: no usable state page was given (check), the answers alone were compared")
        open_.append("other timings: all members were released at the same moment")
        solid = not missing and self.closing is not None and not doubt
        confidence = "tentative" if not solid or not useful and len(hits) < 2 else "confirmed" if useful and len(hits) > 1 else "firm"
        shown = [_shown(r) for r in best.reqs]
        one_by_one = "; ".join(f"order {' '.join(str(i + 1) for i in c.order)}: " + (
            describe(self.moved_by(c)) if useful else " ".join(str(r.status) for r in c.responses)) for c in self.controls)
        together = describe(self.moved_by(best)) if useful else f"{answers} members got the success that only the first one gets one by one"
        return Finding(
            check_id="race.multi_endpoint", title="Race condition between different requests: together they do what no order of them does",
            severity="high" if useful and answers >= 2 else "medium", confidence=confidence, url=shown[0].url, method=shown[0].method,
            evidence=f"Released together: {together}. One by one: {one_by_one}. Seen in {len(hits)} of {len(self.rounds)} round(s)."
                     + (f" Doubt: {doubt}." if doubt else ""),
            request=shown[0], steps=shown[1:], response=best.responses[0], cwe="CWE-362",
            description="The requests use the same data without a common lock, so one reads it before the other has written. Whether the "
                        "result harms anybody (money, goods, rights) is for you to judge from the change shown. " + VERIFY,
            remediation="Let all requests that touch this data take the same row lock or version check inside one transaction. " + _FIX,
            references=_REFERENCES, detail={"members": data["members"], "controls": data["controls"], "rounds": data["rounds"],
                                            "judged_by": "state" if useful else "answers", "not_tested": open_})


class _Lost(Exception):
    """No request reached the server."""
