"""Race a limited action (coupon, invitation, withdrawal, vote) on your own test account: does
sending the request many times at once get more successes than sending it one by one?

``--request`` is a text file with a raw HTTP request, a curl command, or any format the scanner
imports. Raw requests use https unless the request line holds a full ``http://`` URL. Separate
several requests with a line that starts with ``###``.

Every group needs a *fresh* limit, because the control uses it up. Put equivalent requests in the
file, each with its own unused coupon, invitation or account: the first is used for the sequential
control, the next ones for the parallel rounds. With a single request the rounds reuse it, which
only helps for limits that refill by themselves; the tool says when a round was inconclusive.

How a verdict is reached:

1. Control: the request is sent one at a time until three answers in a row are the same refusal.
   The answers before it are the successes the limit allows. No visible limit, no verdict.
2. Each round releases ``count`` copies together (last-byte synchronisation, HTTP/1.1).
3. Answers are grouped by status and normalised body. Only groups that look exactly like the
   control's successes are counted; unknown answers are listed, never counted.
4. ``race.limit_overrun`` is reported when a round has more successes than the control allowed:
   ``firm`` after one such round, ``confirmed`` after two.

Requests: at most ``count`` for the control plus ``count + 1`` per round (default 32, maximum 180).
This is a write test. It runs only with ``state_changing`` allowed.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

from ..compare import normalise
from ..http import Req, Resp
from ..model import Finding, insertion_points
from ..raw import MAX_RACE
from ..seeds import detect, parse
from ..session import Param, ToolResult

NAME = "race"
HELP = "race condition test of a limited action on your own account (writes data)"
PARAMS = (
    Param("request", "raw HTTP request, curl command or importable file; '###' lines separate several",
          kind="text", required=True, file=True),
    Param("count", f"copies released together (3 to {MAX_RACE})", kind="int", default=10),
    Param("rounds", "parallel groups (1 to 5)", kind="int", default=2),
    Param("baseline", "send the sequential control first (without it nothing can be reported)", kind="bool", default=True),
)
REFUSALS = 3                # equal refusals in a row that end the control
_REQUEST_LINE = re.compile(r"[A-Z]{3,20} \S+ HTTP/\d")
VERIFY = ("Look at the real state (balance, order list, number of redemptions): the answers alone do not prove that the action "
          "was applied more than once, an idempotent server may repeat its success message.")


def parse_requests(text: str) -> list:
    """Requests in the file, in order. Raises ``ValueError`` when there is none."""
    blocks = [b.strip("\r\n") for b in re.split(r"(?m)^###.*$", text)] if re.search(r"(?m)^###", text) else [text]
    out = []
    for block in blocks:
        block = block.lstrip()
        if not block.strip():
            continue
        if _REQUEST_LINE.match(block):
            out.append(_raw(block))
        elif detect(block) == "curl":
            out += parse(block, "curl")
        else:
            out += parse(block)
    if not out:
        raise ValueError("no request found: give a raw HTTP request, a curl command or an importable file")
    return out


def _raw(block: str) -> Req:
    from ...reqlab.http_raw import body_text, parse_request
    r = parse_request(block)
    if not r.url:
        raise ValueError("the raw request has no Host header")
    skip = {"host", "content-length", "connection", "transfer-encoding", "accept-encoding"}
    headers = tuple((k, v) for k, v in r.headers if k.lower() not in skip)
    return Req(r.url, r.method, headers, body_text(r.headers, r.body).rstrip("\r\n"))


def outcome(req: Req, resp: Resp) -> tuple:
    """Group key of an answer: status and body without numbers, ids and the request's own values."""
    if not resp.ok:
        return (0, resp.error.split(":")[0][:60])
    own = [p.value for p in insertion_points(req) if len(p.value) >= 3]
    text = re.sub(r"\d+", "#", normalise(resp.body, own) + "|" + normalise(resp.header("location"), own))
    return (resp.status, hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:12])


@dataclass
class Control:
    """What the limit allows when requests come one by one."""

    outcomes: list = field(default_factory=list)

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
                and self.outcomes[-1] not in self.success and all(200 <= s < 400 for s, _ in self.success))


def sequential(session, req: Req, count: int) -> Control:
    control = Control()
    for _ in range(count):
        control.outcomes.append(outcome(req, session.send(req)))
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


def _refuse(text: str) -> ToolResult:
    return ToolResult(data={"ran": False, "reason": text}, lines=[text])


def run(session, params) -> ToolResult:
    reqs, count, rounds = parse_requests(params["request"]), params["count"], params["rounds"]
    if not 3 <= count <= MAX_RACE or not 1 <= rounds <= 5:
        raise ValueError(f"count must be 3 to {MAX_RACE} and rounds 1 to 5")
    if not session.allows_risk("state_changing"):
        return _refuse("nothing sent: a race is a write test, allow state_changing (--allow state-changing) and use your own account")
    if session.raw_send is None:
        return _refuse("nothing sent: the race tool is not available here (no raw sender)")
    for r in reqs:
        if not session.client.allows(r.url):
            return _refuse(f"nothing sent: outside the engagement scope: {r.url}"[:300])

    lines, data = [], {"ran": True, "requests_in_file": len(reqs), "count": count, "control": None, "rounds": []}
    control, queue = None, list(reqs)
    if params["baseline"]:
        control = sequential(session, queue[0], count)
        data["control"] = {"sent": len(control.outcomes), "allowed": control.allowed if control.limited else None,
                           "statuses": [s for s, _ in control.outcomes], "limit_seen": control.limited}
        if not control.limited:
            lines.append("control: no success followed by refusals when the requests came one by one (statuses "
                         + " ".join(str(s) for s, _ in control.outcomes) + "). Either there is no limit here or it was already "
                         "used up; no parallel group was sent")
            return ToolResult(data=data, lines=lines)
        lines.append(f"control: {control.allowed} success(es), then refused, one request at a time")
        queue = queue[1:]
    overruns = []
    for number in range(1, rounds + 1):
        fresh = bool(queue)
        req = queue.pop(0) if fresh else reqs[-1]
        responses = session.raw_send.race([req] * count)
        rows = groups(req, responses)
        won = sum(r["count"] for r in rows if control and r["key"] in control.success)
        data["rounds"].append({"round": number, "fresh_request": fresh, "successes": won if control else None,
                               "groups": [{k: v for k, v in r.items() if k != "key"} for r in rows]})
        lines.append(f"round {number}: " + ", ".join(f"{r['count']} x {r['status'] or 'no answer'}" for r in rows)
                     + (f"; {won} like the control's success" if control else ""))
        if control and won > control.allowed:
            overruns.append((req, won, next(r for r in responses if outcome(req, r) in control.success)))
        elif not fresh and won == 0 and control:
            lines.append("inconclusive: the limit was already used up. Add a second request with an unused coupon/account "
                         "to the file, separated by a ### line")
            break
    if control is None:
        lines.append("no control was sent, so nothing is reported: compare the groups with what the limit should allow")
    data["overrun_rounds"] = len(overruns)
    if not overruns:
        return ToolResult(data=data, lines=lines)
    req, won, resp = max(overruns, key=lambda o: o[1])
    lines.append("to verify: " + VERIFY)
    return ToolResult(data=data, lines=lines, findings=[Finding(
        check_id="race.limit_overrun", title="Race condition: a limit can be exceeded with simultaneous requests",
        severity="high", confidence="confirmed" if len(overruns) > 1 else "firm", url=req.url, method=req.method,
        evidence=f"One by one: {control.allowed} success(es), then refused ({control.outcomes[-1][0]}). {count} at once: "
                 f"{won} answers equal to the success. Seen in {len(overruns)} of {len(data['rounds'])} round(s).",
        request=req, response=resp, cwe="CWE-362",
        description="The limit is checked and used in separate steps, so requests that arrive together pass the check before "
                    "any of them has been recorded. " + VERIFY,
        remediation="Make check and use one atomic step: a unique constraint, a conditional UPDATE, a row lock or an "
                    "idempotency key checked inside the same transaction.",
        references=("https://portswigger.net/web-security/race-conditions",
                    "https://cwe.mitre.org/data/definitions/362.html"),
        detail={"allowed_one_by_one": control.allowed, "parallel_successes": [o[1] for o in overruns], "group_size": count})])
