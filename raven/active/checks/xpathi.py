"""XPath injection: expression errors and true/false pairs in syntax that SQL does not accept.

SQL and XPath quote strings the same way, so ``' and '1'='1`` proves neither. The pairs here use
``starts-with('1234','1234')``: a function in XPath 1.0 and later, a syntax error in SQL (``WITH`` is a reserved
word there). ``sqli.boolean`` in turn writes ``AND`` in capitals, which XPath rejects, so one flaw is not
reported as both. Messages that come from a SQL database (MySQL's ``XPATH syntax error`` of
``extractvalue``) are ignored.

Only ``and`` is used: a payload can narrow what the original expression selects, never widen it.

Requests per insertion point without a finding (baselines are shared): error 1, at most 9 when an XPath error
shows but cannot be proven; boolean usually 1-6, at most 11 (22 when the page answers at random). A hit costs error
at most 9, boolean at most 22.
Limits: a value that selects nothing (a failed login), or a page that looks the same for every
result, is missed. Positions (``item[7]``) and values used as element names are not covered.
"""
from __future__ import annotations

import html
import re

from ..http import Resp
from ..model import Check, CheckInfo
from ..registry import register
from .sqli import Context, Differ, Unstable, db_error, prove, rnd

REFERENCES = (
    "https://owasp.org/www-community/attacks/XPATH_Injection",
    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
    "07-Input_Validation_Testing/09-Testing_for_XPath_Injection",
)
REMEDIATION = ("Bind the value as an XPath variable (precompiled expression with a variable resolver) instead of pasting "
               "it into the expression; where that is impossible, accept only characters from an allow-list.")

_ERROR = re.compile(
    r"XPathExpressionException|XPathEvalError|XPathSyntaxError|XPath::SyntaxError|XPath\.XPathException|XPathParserException"
    r"|xmlXPath(?:Eval|CompOpEval|CompiledEval)|trans\.XPathException|\bXPST\d{4}\b"
    r"|(?:DOMXPath::(?:query|evaluate)|SimpleXMLElement::xpath|xpath_eval(?:_expression)?)\(\)[^\n]{0,80}(?:invalid|error|failed|unfinished)"
    r"|(?:invalid|malformed) xpath|xpath (?:parse|syntax) error\b(?!: ')|error (?:in|parsing|evaluating) (?:the )?xpath"
    r"|has an (?:invalid token|unclosed string)", re.I)


def xpath_error(resp: Resp) -> str:
    """Excerpt when the response says that an XPath expression does not parse."""
    body = html.unescape(resp.body[:200_000])
    m = _ERROR.search(body)
    return " ".join(body[max(0, m.start() - 60): m.end() + 120].split())[:240] if m and not db_error(resp) else ""


SINGLE = Context("single-quoted string", "{v}' and {c} and '5'='5")
DOUBLE = Context("double-quoted string", '{v}" and {c} and "5"="5')
SINGLE_CALL = Context("single-quoted function argument", "{v}') and {c} and contains('5','5")
DOUBLE_CALL = Context("double-quoted function argument", '{v}") and {c} and contains("5","5')
NUMBER = Context("number", "{v} and {c}")


def contexts(value: str) -> list:
    return ([NUMBER] if re.fullmatch(r"-?\d{1,15}(?:\.\d{1,6})?", value) else []) + [SINGLE, DOUBLE, SINGLE_CALL, DOUBLE_CALL]


@register
class XpathError(Check):
    """An unbalanced quote breaks the expression and a balanced one does not."""

    info = CheckInfo(
        id="xpathi.error", title="XPath injection (expression error)", severity="high", cwe="CWE-643",
        tags=("injection", "xpathi"), model="xcat, Burp Scanner", remediation=REMEDIATION, references=REFERENCES)

    def run_point(self, ctx, point, baseline):
        broken = point.append("'\"")
        resp = ctx.send(broken)
        text = xpath_error(resp)
        if not text or xpath_error(baseline):
            return
        for context in contexts(point.value):
            n = rnd()
            control = point.build(context.render(point.value, f"starts-with('{n}','{n}')"))
            calm = ctx.send(control)
            if not calm.ok or calm.status == 429 or xpath_error(calm):
                continue
            # Random digits: a search page that lists articles about XPath errors finds nothing for them.
            if not xpath_error(ctx.send(point.append(f"{rnd()}'\""))) or xpath_error(ctx.send(control)) \
                    or not xpath_error(ctx.send(point.append(f"{rnd()}\"'"))):
                return
            yield self.finding(
                url=broken.url, point=point, request=broken, response=resp, steps=[control], confidence="confirmed",
                title=f"XPath injection in {point.name} (expression error)",
                evidence=f"Unbalanced quotes break the XPath expression three times; a balanced condition does not, twice. "
                         f"Error: {text}",
                description="The value is part of the text of an XPath expression.",
                detail={"via": "error", "context": context.name})
            return


@register
class XpathBoolean(Check):
    """The page follows a condition that only an XPath engine can evaluate."""

    info = CheckInfo(
        id="xpathi.boolean", title="XPath injection (boolean-based)", severity="high", cwe="CWE-643",
        tags=("injection", "xpathi"), model="xcat, Burp Scanner", remediation=REMEDIATION, references=REFERENCES)

    def run_point(self, ctx, point, baseline):
        value, differ = point.value, Differ.learn(ctx, point)
        if differ is None:
            return
        junk = differ.get(f"{value}'\"{rnd()}")
        if not junk.ok or junk.status == 429 or differ.same(junk):
            return
        for context in contexts(value):
            quote = '"' if '"' in context.template else "'"
            try:
                proof = prove(differ, lambda cond, c=context: c.render(value, cond),
                              cond=f"starts-with({quote}{{}}{quote},{quote}{{}}{quote})")
            except Unstable:
                return
            if proof is None:
                continue
            request = point.build(proof.false)
            yield self.finding(
                url=request.url, point=point, request=request, response=proof.response, confidence="confirmed",
                title=f"XPath injection in {point.name} (boolean-based)",
                steps=[point.build(proof.true), point.request],
                evidence=f"6 of 6 random pairs agree: {proof.true!r} returns the original page, {proof.false!r} does "
                         f"not ({proof.why}). Context: {context.name}. SQL does not parse starts-with().",
                description="A condition added to the value is evaluated by the XPath engine, so the XML document can be "
                            "read one yes/no question at a time.",
                detail={"via": "boolean", "context": context.name, "true": proof.true, "false": proof.false})
            return
