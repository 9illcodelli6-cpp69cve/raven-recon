"""Server-side evaluation of the value as program code (``eval`` and expression languages).

The value is replaced with an expression that joins two random markers around a product, such as
``'mkqt'+(311*427)+'bzrw'``. Evaluated, it reads ``mkqt132797bzrw``; that text is never sent, so an echo cannot
match, and a calculator that only knows numbers cannot join strings. Written without its outer quotes the same
expression breaks out of a quoted string. The forms cover:

* ``'..'+(a*b)+'..'``    JavaScript, and the Java languages SpEL, OGNL, MVEL and Groovy
* ``'..%d'%(a*b)+'..'``  Python and Ruby
* ``'..'.(a*b).'..'``    PHP and Perl
* ``'..'+=(a*b)+='..'``  Java EL 3 (there ``+=`` joins strings and assigns nothing)

Payloads hold constants and operators only: no function is called, no name is read, nothing is assigned.
SQL joins strings with other operators, so a SQL injection does not match.

Proof: two rounds with new numbers and markers, and a control with the same arithmetic but without the joining
operators that must not show its product (a page that fills in sums inside any text would). Because a template engine in
code context evaluates these forms as well, a hit is followed by a run of ``ssti.eval`` on the point; if that proves a
template injection this check reports nothing: the flaw is listed there, so keep both checks selected.

Requests per insertion point without a finding (baselines are shared): 1 when unbalanced quotes change nothing,
else 11; 2 more when a page computes sums. A hit adds at most 3 and the up to 14 of ``ssti.eval``.
Limits: only values whose result reaches the response are found, not blind evaluation; statement contexts, Lua,
ASP and expression languages without string joining are not covered. The engine may be a sandbox: what it gives access to
is not tested.
"""
from __future__ import annotations

import re
from typing import NamedTuple

from ..http import Resp
from ..model import Check, CheckInfo
from ..registry import register
from .sqli import Differ, rnd
from .ssti import SstiEval, _mark, _operands, _text

_FILTERED = (403, 406, 429)


class Form(NamedTuple):
    """``{q}`` is the quote, ``{l}``/``{r}`` the markers, ``{e}`` the arithmetic in brackets."""

    languages: str
    template: str


JOIN = Form("JavaScript or a Java expression language", "{q}{l}{q}+{e}+{q}{r}{q}")
FORMAT = Form("Python or Ruby", "{q}{l}%d{q}%{e}+{q}{r}{q}")
DOT = Form("PHP or Perl", "{q}{l}{q}.{e}.{q}{r}{q}")
EL = Form("Java EL 3", "{q}{l}{q}+={e}+={q}{r}{q}")
# (form, quote, break out of a string with that quote)
PLAN = tuple((form, "'", False) for form in (JOIN, FORMAT, DOT, EL)) + tuple(
    (form, quote, True) for quote in "'\"" for form in (JOIN, FORMAT, DOT))


def expression(form: Form, quote: str, inside: bool, arithmetic: str) -> tuple:
    """(payload, left marker, right marker)"""
    left, right = _mark(), _mark()
    text = form.template
    for name, value in (("{q}", quote), ("{l}", left), ("{r}", right), ("{e}", f"({arithmetic})")):
        text = text.replace(name, value)
    return (text[1:-1] if inside else text), left, right


@register
class CodeEval(Check):
    info = CheckInfo(
        id="evali.expression", title="Server-side code evaluation", severity="high", cwe="CWE-95",
        tags=("injection", "evali", "rce"), model="Burp Scanner, commix (eval-based)",
        remediation="Do not pass input to eval(), Function(), instance_eval, assert() or an expression parser. Parse the "
                    "expected type, or use an evaluator restricted to the operations the feature needs.",
        references=("https://owasp.org/www-community/attacks/Direct_Dynamic_Code_Evaluation_Eval%20Injection",
                    "https://owasp.org/www-community/vulnerabilities/Expression_Language_Injection"))

    def run_point(self, ctx, point, baseline):
        differ = Differ.learn(ctx, point)
        if differ is None:
            return
        # Unbalanced quotes stop any of these languages from parsing. Same page: nothing is evaluated.
        junk = differ.get(f"{point.value}'\"{rnd()}")
        if not junk.ok or junk.status in _FILTERED or differ.same(junk):
            return

        def evaluates(form, quote, inside) -> tuple:
            a, b = _operands()
            payload, left, right = expression(form, quote, inside, f"{a}*{b}")
            request = point.build(payload)
            resp = ctx.send(request)
            return request, resp, payload, f"{left}{a * b}{right}"

        def shows(resp: Resp, text: str) -> bool:
            return resp.ok and text.lower() in _text(resp).lower()

        for form, quote, inside in PLAN:
            _, resp, _, want = evaluates(form, quote, inside)
            if not shows(resp, want):
                continue
            request, resp, payload, want = evaluates(form, quote, inside)
            if not shows(resp, want):
                return
            a, b = _operands()
            left, right = _mark(), _mark()
            control = point.build(f"{left}({a}*{b}){right}")
            if re.search(rf"{left}\W{{0,8}}{a * b}\W{{0,8}}{right}", _text(ctx.send(control)), re.I):
                return                                        # the page computes sums in any text by design
            if next(iter(SstiEval().run_point(ctx, point, baseline) or ()), None):
                return
            language = self._language(ctx, point, form, quote, inside)
            where = f"inside a string in {'single' if quote == chr(39) else 'double'} quotes" if inside else "as an expression"
            yield self.finding(
                url=request.url, point=point, request=request, response=resp, steps=[control], confidence="confirmed",
                title=f"Server-side code evaluation in {point.name} ({language})",
                evidence=f"{payload} came back as {want}, which was never sent; a first probe with other numbers was evaluated "
                         f"too, and the same arithmetic without the joining operators was not. The value is used {where}.",
                description="The value runs as program code on the server. Only constant arithmetic was evaluated; whether "
                            "the evaluator gives access to files, data or commands was not tested.",
                detail={"language": language, "context": "string" if inside else "expression", "payload": payload,
                        "rendered": want})
            return

    @staticmethod
    def _language(ctx, point, form, quote, inside) -> str:
        """Tells two languages of a form apart where an operator alone does it (one request)."""
        # typeof exists only in JavaScript; -7/2 is -4 in Ruby and Python 2, and %d cuts -3.5 to -3 in Python 3.
        probe = {JOIN: "typeof 7", FORMAT: "-7/2"}.get(form)
        if probe is None:
            return form.languages
        payload, left, right = expression(form, quote, inside, probe)
        m = re.search(rf"{left}(number|-3|-4){right}", _text(ctx.send(point.build(payload))), re.I)
        return {"number": "JavaScript", "-3": "Python", "-4": "Ruby or Python 2"}.get(
            m[1].lower() if m else "", "a Java expression language" if form is JOIN else form.languages)
