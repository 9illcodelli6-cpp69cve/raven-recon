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

A number that goes into a sum never shows markers (``eval(value + " * 10")``). There the value is multiplied with a comparison of
constants that only one family of languages accepts: ``2*(typeof 41=='number')`` is still 2, ``2*(typeof 41=='string')`` is 0.
Proof: the page follows the truth four times. A calculator, a database and a cast to a number treat both forms alike.

Proof for the others: two rounds with new numbers and markers, and a control with the same arithmetic but without the joining
operators that must not show its product (a page that fills in sums inside any text would). Because a template engine in
code context evaluates these forms as well, a hit is followed by a run of ``ssti.eval`` on the point; if that proves a
template injection this check reports nothing: the flaw is listed there, so keep both checks selected.

Requests per insertion point without a finding (baselines are shared): 1 when unbalanced quotes change nothing,
else 6, and 6 more when text added to the value shows in the page; 2 more when a page computes sums; a number 1 more, and 4 when the page takes ``2*1`` for 2. A hit adds at most 3 and the up to 14 of ``ssti.eval``.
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
from .sqli import _NUMBER, Differ, rnd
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

# (languages, true, false): comparisons of constants. {a}, {b} are random letters, {n} a random number.
TRUTHS = (("JavaScript", "{v}*(typeof {n}=='number')", "{v}*(typeof {n}=='string')"),
          ("Python", "{v}*('{a}'*2=='{a}{a}')", "{v}*('{a}'*2=='{a}{b}')"),
          ("PHP", "{v}*('{a}'.'{b}'=='{a}{b}')", "{v}*('{a}'.'{b}'=='{b}{a}')"),
          ("Ruby or a Java expression language", "('{a}'+'{b}'=='{a}{b}' ? {v} : 0)", "('{a}'+'{b}'=='{b}{a}' ? {v} : 0)"))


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

        if _NUMBER.fullmatch(point.value) and float(point.value) and (found := self._number(differ, point)):
            yield found
            return
        # Inside a quoted string any text added to the value would show as well.
        mark = _mark()
        plan = PLAN if shows(differ.ctx.send(point.append(mark)), mark) else [p for p in PLAN if not p[2]]
        for form, quote, inside in plan:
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

    def _number(self, differ, point):
        """The value is part of a calculation: the page shows a result of it, never the value."""
        value = point.value
        if differ.expect(lambda: differ.get(f"{value}*1"), True) is None:
            return None

        def render(template):
            a, b = _mark()[:3], _mark()[:3] + "q"           # never the same text
            return template.replace("{v}", value).replace("{n}", str(rnd())).replace("{a}", a).replace("{b}", b)
        for language, true, false in TRUTHS:
            shown, differ.others = {}, []
            for want in (True, False, False, True, False, True, True, False):
                payload = render(true if want else false)
                resp = differ.expect(lambda: differ.get(payload), want)
                if resp is None or resp.status in _FILTERED:
                    break
                shown.setdefault(want, (payload, resp))
            else:
                if not differ.stands():
                    return None
                (yes, _), (no, resp) = shown[True], shown[False]
                return self.finding(
                    url=point.request.url, point=point, request=point.build(no), response=resp, steps=[point.build(yes), point.request],
                    confidence="confirmed", title=f"Server-side code evaluation in {point.name} ({language})",
                    evidence=f"{yes} gives the page of {value} and {no} another one, four times each with new constants. Only {language} "
                             "reads these comparisons.",
                    description="The value runs as program code on the server. Only comparisons of constants were evaluated; whether "
                                "the evaluator gives access to files, data or commands was not tested.",
                    detail={"language": language, "context": "number", "payload": yes, "false": no})
        return None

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
