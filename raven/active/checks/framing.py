"""HTTP request framing disagreement (request smuggling), found by timing only.

A front end and a back end that disagree on where a request ends make one of them wait for
bytes that never come. Both probes are the documented, incomplete requests:

* CL.TE: ``Content-Length`` covers one chunk but not the end of the chunked body. A back end
  that reads chunks waits for the next one.
* TE.CL: the chunked body is complete, ``Content-Length`` asks for one byte more. A back end
  that counts bytes waits for it.

Safety. No probe contains a second request or a prefix of one. The CL.TE probe ends in an
invalid chunk size, so a front end that reads chunks rejects it instead of forwarding it. On a
CL.TE system the TE.CL probe would leave one byte on a connection shared with other users, so
all CL.TE variants run first and the TE.CL probe is sent only if *every one* of them was
answered at once; any slow or missing answer ends the check. Every connection is closed after one request.

Proof. A probe counts only if the server sends nothing at all before the deadline, while a
well-formed request of exactly the same size, with the same header spelling, is answered
quickly, and this holds ``REPEATS`` times in a row. For CL.TE the same bytes with a
``Content-Length`` that covers them all must be answered too: this rules out a lone server
that merely hangs on a bad chunk.

Cost per host: 13 requests when nothing hangs (1 control, 6 CL.TE, 6 TE.CL), at most 10 more to
confirm a probe that hangs; the check ends there, confirmed or not. Not covered: HTTP/2 downgrade issues, endpoints other than ``/``, and gateways
that answer with their own timeout page in under ``WAIT`` seconds.
"""
from __future__ import annotations

from ..http import Req
from ..model import Check, CheckInfo
from ..registry import register

WAIT = 5.0                  # seconds without a byte that count as "the server is waiting"
REPEATS = 5                 # a server that stalls at random passes 3 rounds now and then
COMPLETE = b"0\r\n\r\n"     # an empty chunked body, 5 bytes

# Spellings of the header that servers are known to treat differently.
VARIANTS = (
    ("plain", (b"Transfer-Encoding: chunked",)),
    ("space before colon", (b"Transfer-Encoding : chunked",)),
    ("tab before value", (b"Transfer-Encoding:\tchunked",)),
    ("folded line", (b"Transfer-Encoding:", b" chunked")),
    ("unknown coding", (b"Transfer-Encoding: xchunked",)),
    ("duplicate header", (b"Transfer-Encoding: chunked", b"Transfer-Encoding: x")),
)
# name -> (body, Content-Length that is wrong for it)
PROBES = {"CL.TE": (b"1\r\nA\r\nQ\r\n\r\n", 4), "TE.CL": (COMPLETE + b"X", 6)}
SIZE = max(len(body) for body, _ in PROBES.values())


def message(head: list, te: tuple, body: bytes, length: int) -> bytes:
    """One request; a padding header makes every message of a variant equally long."""
    pad = b"X-Pad: " + b"a" * (1 + SIZE - len(body) + 2 - len(str(length)))
    lines = [*head, pad, b"Connection: close", *te, b"Content-Length: %d" % length]
    return b"\r\n".join(lines) + b"\r\n\r\n" + body


@register
class Framing(Check):
    info = CheckInfo(
        id="smuggling.timing", title="HTTP request smuggling: front end and back end disagree on request length",
        scope="host", severity="high", risk="intrusive", exclusive=True, cwe="CWE-444", tags=("smuggling", "framing"),
        model="HTTP Request Smuggler, smuggler, smugglex",
        remediation="Use HTTP/2 end to end or make the front end normalise ambiguous requests; make the back end reject "
                    "requests that carry both Content-Length and Transfer-Encoding, and close the connection after them.",
        references=("https://portswigger.net/web-security/request-smuggling/finding",
                    "https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn",
                    "https://www.rfc-editor.org/rfc/rfc9112#section-6.3"))

    def run_host(self, ctx, base_url):
        raw = ctx.raw_send
        if raw is None:
            ctx.log("smuggling.timing: not available here (no raw sender)")
            return
        head = raw.head_lines(Req(base_url, "POST"))

        def send(te, body, length):
            return raw.exchange(base_url, message(head, te, body, length), WAIT)

        def quick(result):
            """Answered (or refused) at once: the opposite of waiting."""
            return not result.timed_out and not result.blocked and result.elapsed_ms < WAIT * 400 \
                and bool(result.status or result.closed)

        if not quick(send(VARIANTS[0][1], COMPLETE, len(COMPLETE))):
            ctx.log("smuggling.timing: the well-formed control was not answered quickly, timing is not usable")
            return
        for kind, (body, length) in PROBES.items():     # CL.TE first, see the module docstring
            for name, te in VARIANTS:
                first = send(te, body, length)
                found = self._confirm(kind, name, te, send, quick, base_url) if first.silent else None
                if found:
                    yield found
                if not quick(first):
                    if not found:
                        ctx.log(f"smuggling.timing: unclear answer to a {kind} probe, the rest was left out for safety")
                    return

    def _confirm(self, kind, name, te, send, quick, url):
        body, length = PROBES[kind]
        if kind == "CL.TE" and not quick(send(te, body, len(body))):
            return None
        times = []
        for left in range(REPEATS - 1, -1, -1):
            control = send(te, COMPLETE, len(COMPLETE))
            if not (quick(control) and control.status):
                return None
            times.append(control.elapsed_ms)
            if left and not send(te, body, length).silent:
                return None
        receiver = "reads the chunked body" if kind == "CL.TE" else "counts Content-Length"
        return self.finding(
            url=url, confidence="confirmed", title=f"{self.info.title} ({kind})",
            evidence=f"{kind} probe ({name}): no byte in {WAIT:g} s, {REPEATS} of {REPEATS} times; well-formed request of "
                     f"the same size answered in {max(times)} ms at most ({control.status}), {len(times)} times.",
            description=f"The front end forwarded a request that the back end considers unfinished: the back end {receiver}, the "
                        "front end does not. Timing shows the disagreement only. Impact (another user's request or a "
                        "front-end rule being affected) was not tested; agree on a safe confirmation with the program first.",
            detail={"type": kind, "te_header": [t.decode() for t in te], "content_length": length,
                    "body": body.decode(), "control_ms": times, "wait_s": WAIT})
