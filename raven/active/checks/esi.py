"""Edge Side Includes and server-side includes evaluated in reflected input.

A cache, CDN or web server that processes include directives cannot tell the page's own directives from reflected
input. One request carries two harmless ones between random markers:

* ESI: ``<!--esi TEXT-->``. Every ESI processor removes the wrapper and leaves the text.
* SSI: ``<!--#echo var="DATE_GMT"-->``, the date of the server.

Proof is the processed form, never the literal one: the text without its wrapper, or a date in place of the directive.
Each is repeated with new markers, next to a control: a comment with a random name must keep its wrapper (or vanish
with its content, as in an HTML sanitiser), and the echo of a random variable name must not give a date. Nothing is included, fetched or
executed, and no other variable is read.

Requests per insertion point: 1 without a finding, 3 at most with one.
Limits: only input reflected without HTML encoding in the same response is seen, not stored input. Some proxies process a page only
when it has a certain header or content type. Whether ``include`` may fetch other addresses, or SSI ``exec`` is enabled, is not
tested.
"""
from __future__ import annotations

import re

from ..model import Check, CheckInfo
from ..registry import register
from .ssti import _mark, _text

# Apache and nginx default (%A, %d-%b-%Y %H:%M:%S %Z), ctime, ISO and epoch styles all have a clock or a year.
_DATE = r"(?=[^<]{0,80}?(?:\d{1,2}:\d{2}|(?<!\d)(?:20\d\d|1\d{9})(?!\d)))[^<>\"#]{4,80}?"


class _Probe:
    """One payload: an ESI-style comment called ``name`` and an echo of ``variable``."""

    def __init__(self, name: str = "esi", variable: str = "DATE_GMT"):
        self.marks = a, b, c, d = [_mark() for _ in range(4)]
        self.payload = f'{a}<!--{name} {b}-->{c}<!--#echo var="{variable}"-->{d}'

    def unwrapped(self, text: str) -> str:
        a, b, c, _ = self.marks
        m = re.search(rf"{a}\s{{0,5}}{b}\s{{0,5}}{c}", text)
        return m[0] if m else ""

    def dated(self, text: str) -> str:
        m = re.search(rf"{self.marks[2]}({_DATE}){self.marks[3]}", text)
        return m[1].strip() if m else ""


@register
class IncludeEval(Check):
    info = CheckInfo(
        id="esi.eval", title="Include directives in input are processed", severity="high", cwe="CWE-97",
        tags=("injection", "esi", "ssi"), model="Burp Scanner, nuclei DAST",
        remediation="HTML-encode the value where it is printed, and limit ESI or SSI processing to the pages that need it "
                    "(ESI: only responses with a Surrogate-Control header of your own; SSI: only .shtml files, IncludesNOEXEC).",
        references=("https://www.w3.org/TR/esi-lang/", "https://httpd.apache.org/docs/current/mod/mod_include.html",
                    "https://owasp.org/www-community/attacks/Server-Side_Includes_(SSI)_Injection"))

    def run_point(self, ctx, point, baseline):
        first = _Probe()
        text = _text(ctx.send(point.build(first.payload)))
        esi, ssi = bool(first.unwrapped(text)), bool(first.dated(text))
        if not (esi or ssi):
            return
        other = _Probe(_mark(), _mark().upper())
        control = point.build(other.payload)
        calm = ctx.send(control)
        if not calm.ok or other.marks[0] not in _text(calm):
            return                                            # no comparable answer
        esi = esi and not other.unwrapped(_text(calm))
        ssi = ssi and not other.dated(_text(calm))
        if not (esi or ssi):
            return
        again = _Probe()
        request = point.build(again.payload)
        resp = ctx.send(request)
        text = _text(resp)
        for found, kind, shown, what in (
                (esi, "Edge Side Includes", again.unwrapped(text), "the <!--esi --> wrapper was removed and its text kept"),
                (ssi, "Server-Side Includes", again.dated(text), "<!--#echo var=\"DATE_GMT\"--> was replaced by a date")):
            if not found or not shown:
                continue
            yield self.finding(
                url=request.url, point=point, request=request, response=resp, steps=[control], confidence="confirmed",
                title=f"{kind} injection in {point.name}",
                evidence=f"Twice, {what}: {shown!r}. The same with a random comment name and a random variable was not.",
                description="Input is processed as an include directive after the page is built. Depending on the "
                            "configuration a directive can fetch other addresses from inside the network, read request "
                            "data such as cookies, or (SSI exec) run commands. None of that was tried.",
                detail={"kind": "esi" if kind.startswith("Edge") else "ssi", "payload": again.payload,
                        "processor": resp.header("surrogate-control")[:80] or resp.header("via")[:80] or resp.header("server")[:80]})
            return
