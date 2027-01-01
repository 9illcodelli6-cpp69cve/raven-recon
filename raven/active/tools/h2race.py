"""Race a limited action on your own test account over HTTP/2, with the single-packet technique.

Same test and same reasoning as the ``race`` tool (read its description for the file format and the
verdicts): the request is sent one at a time until it is refused, which shows how often the limit
allows it; then ``count`` copies are released together, and only a round with *more* successes than
that control is a finding. Every group needs a fresh limit, so put equivalent requests with unused
coupons, invitations or accounts in the file, separated by ``###`` lines.

What differs: all copies travel on one connection and the bytes that complete them leave in one
packet, so the time they need on the network no longer spreads them. That helps with remote
servers and short race windows. The control uses HTTP/2 as well, on a new connection each time, so
both sides of the comparison take the same way through the front end.

What it cannot see: whether the front end passes the copies on at the same time. Some work off one
connection in order, and a few lock per session. No finding here is not a proof; try ``race`` too.

Without HTTP/2 on the server nothing but the connection is made, and the tool says to use ``race``.
A server that allows fewer parallel requests than ``count`` gets as many as it allows.

Requests: one connection test per origin, then at most ``count`` for the control and ``count + 1`` per
round (default 63, maximum 186 with one origin). A write test: it runs only with ``state_changing``.
"""
from __future__ import annotations

from dataclasses import replace
from urllib.parse import urlsplit

from ..h2 import MAX_STREAMS, H2Sender, H2Unavailable
from ..session import Param, ToolResult
from . import race

NAME = "h2race"
HELP = "single-packet HTTP/2 race of a limited action on your own account (writes data)"
PARAMS = (
    Param("request", "raw HTTP request, curl command or importable file; '###' lines separate several",
          kind="text", required=True, file=True),
    Param("count", f"copies released together (3 to {MAX_STREAMS})", kind="int", default=20),
    Param("rounds", "parallel groups (1 to 5)", kind="int", default=2),
    Param("baseline", "send the sequential control first (without it nothing can be reported)", kind="bool", default=True),
)


def run(session, params) -> ToolResult:
    reqs, count = race.parse_requests(params["request"]), params["count"]
    if not 3 <= count <= MAX_STREAMS or not 1 <= params["rounds"] <= 5:
        raise ValueError(f"count must be 3 to {MAX_STREAMS} and rounds 1 to 5")
    notes = []
    # What ``race`` is going to refuse must not cause a connection here.
    if session.allows_risk("state_changing") and session.raw_send is not None and all(session.client.allows(r.url) for r in reqs):
        sender = H2Sender(session.raw_send)
        session = _over_h2(session, sender)
        for origin in dict.fromkeys("{0.scheme}://{0.netloc}/".format(urlsplit(r.url)) for r in reqs):
            try:
                most = sender.probe(origin)["max_streams"]
            except H2Unavailable as exc:
                return race._refuse(f"no request sent: no single-packet race with {origin}: {exc}. Use the race tool, which "
                                    "synchronises the last byte over HTTP/1.1")
            if most < 3:
                return race._refuse(f"no request sent: {origin} allows only {most} requests at once on a connection. Use the race tool")
            if most < count:
                notes.append(f"{origin} allows {most} requests at once on a connection: groups of {most} instead of {count}")
                count = most
    result = race.run(session, {**params, "count": count})
    return _label(result, notes)


def _over_h2(session, sender: H2Sender):
    """The session as ``race`` uses it, with both its ways of sending going over HTTP/2."""
    inner = replace(session, raw_send=_Group(sender), partial=None)
    inner.send = sender.request
    session.partial = lambda: _label(inner.partial(), []) if inner.partial else ToolResult()
    return inner


class _Group:
    def __init__(self, sender: H2Sender):
        self.race = sender.race_window


def _label(result: ToolResult, notes: list) -> ToolResult:
    result.lines = [*notes, *result.lines]
    if isinstance(result.data, dict):
        result.data["transport"] = "HTTP/2, single packet"
    for f in result.findings:
        f.detail["transport"] = "HTTP/2, single packet"
        f.evidence += " Sent over HTTP/2, all copies completed by one packet."
    return result
