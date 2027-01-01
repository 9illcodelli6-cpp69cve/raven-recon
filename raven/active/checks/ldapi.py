"""LDAP injection: filter errors and true/false pairs.

``ldapi.error`` appends an unbalanced ``)(``. A filter parser complains about it, and does not about the
same two characters in their escaped form (``\\29\\28``), which are valid in every filter.

``ldapi.boolean`` uses two facts that hold in no other query language RAVEN tests for:

* *Escapes.* In a filter (and in a DN) ``\\65`` is the letter e. ``alic\\65`` must give the page of ``alice``
  and ``alic\\66`` must not. An application that escapes its input sends a literal backslash, so both differ.
* *Conditions.* When the filter is an AND, ``alice)(objectClass=*`` keeps the page and ``alice)(cn=<random>``
  empties it. The negated forms swap the two, which rules out a page or filter that reacts to words.

Nothing here can match more entries than the original value, except that inside an OR filter an added
condition could. The conditions are therefore sent only to requests that read (``may_widen`` in
``sqli``); ``*`` is never put in the value and no attribute of an entry is read.

Requests per insertion point without a finding (baselines, 2 and 3 more once an input matters, are shared): error 1, boolean usually 1-3, at most 18 when
a page follows the pairs for a while. A hit costs error 5, boolean at most 18.
Limits: a value that selects nothing (a failed login) shows no difference and is missed, as is a page
that looks the same for every entry. Values shorter than two characters get the conditions only.
"""
from __future__ import annotations

import html
import re
import secrets
from typing import Optional

from ..http import Resp
from ..model import Check, CheckInfo
from ..registry import register
from .sqli import Differ, db_error, may_widen, rnd

REFERENCES = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
    "07-Input_Validation_Testing/06-Testing_for_LDAP_Injection",
    "https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html",
    "https://www.rfc-editor.org/rfc/rfc4515#section-3",
)
REMEDIATION = ("Escape the value for the place it goes to (RFC 4515 for filters, RFC 4514 for names) with the LDAP "
               "library's own function or filter builder, and accept only the characters the field needs.")

# The filter text no longer parses. "No such object", bind and connection errors are left out: a correctly
# escaped value can cause those too.
_ERROR = re.compile(
    r"bad search filter|InvalidSearchFilterException|ldap\.FILTER_ERROR|LDAPInvalidFilterError|FilterSyntaxInvalidError"
    r"|search filter (?:is|cannot be) (?:invalid|recognized)|the [^\n]{1,200} search filter is invalid"
    r"|filter compile error|ldap[^\n]{0,80}(?:error parsing filter|unexpected end of filter|finished compiling filter)"
    r"|LDAP_FILTER_ERROR|LDAPException[^\n]{0,120}filter", re.I)


def ldap_error(resp: Resp) -> str:
    """Excerpt when the response says that an LDAP filter does not parse."""
    body = html.unescape(resp.body[:200_000])
    m = _ERROR.search(body)
    return " ".join(body[max(0, m.start() - 60): m.end() + 120].split())[:240] if m else ""


@register
class LdapError(Check):
    """An unbalanced parenthesis breaks the filter and an escaped one does not."""

    info = CheckInfo(
        id="ldapi.error", title="LDAP injection (filter error)", severity="high", cwe="CWE-90",
        tags=("injection", "ldapi"), model="Burp Scanner", remediation=REMEDIATION, references=REFERENCES)

    def run_point(self, ctx, point, baseline):
        broken = point.append(")(")
        resp = ctx.send(broken)
        text = ldap_error(resp)
        if not text or ldap_error(baseline) or db_error(resp):
            return
        control = point.append("\\29\\28")
        for _ in range(2):
            # Random digits: a search page that lists articles about LDAP errors finds nothing for them.
            calm = ctx.send(control)
            if not calm.ok or ldap_error(calm) or not ldap_error(ctx.send(point.append(f"{rnd()})("))):
                return
        yield self.finding(
            url=broken.url, point=point, request=broken, response=resp, steps=[control], confidence="confirmed",
            title=f"LDAP injection in {point.name} (filter error)",
            evidence=f"Three times, appending ')(' made the LDAP filter invalid; the escaped form \\29\\28 did not, twice. "
                     f"Error: {text}",
            description="The value is part of the text of an LDAP search filter, so its structure can be changed.",
            detail={"via": "error"})


def escape_at(value: str, index: int, other: bool = False) -> str:
    """``value`` with one character written as ``\\XX``; ``other`` puts a different character there."""
    char = value[index]
    if other:
        # Not the other case of the same letter: most LDAP attributes ignore case.
        char = secrets.choice([c for c in "bdfhjkmpqrtvwxz" if c != char.lower()])
    return f"{value[:index]}{''.join(f'{chr(92)}{b:02x}' for b in char.encode('utf-8', 'replace'))}{value[index + 1:]}"


@register
class LdapBoolean(Check):
    """Filter escapes, or conditions added to the filter, are evaluated."""

    info = CheckInfo(
        id="ldapi.boolean", title="LDAP injection (boolean-based)", severity="high", cwe="CWE-90",
        tags=("injection", "ldapi"), model="Burp Scanner", remediation=REMEDIATION, references=REFERENCES)

    def run_point(self, ctx, point, baseline):
        value, differ = point.value, Differ.learn(ctx, point)
        if differ is None or not value or len(value) > 200:
            return
        # A value the page ignores cannot show a difference.
        if not differ.matters(lambda: differ.get(f"{value}{rnd()}")):
            return
        spots = [i for i, c in enumerate(value) if c.isalnum()]
        if len(value) > 1 and spots:
            last, first = spots[-1], spots[0]
            proof = self._pairs(differ, (
                lambda: (escape_at(value, last), True), lambda: (escape_at(value, last, True), False),
                lambda: (escape_at(value, first), True), lambda: (escape_at(value, first, True), False),
                lambda: (escape_at(value, last, True), False), lambda: (escape_at(value, first), True),
                lambda: (escape_at(value, last), True)))
            if proof:
                extra = may_widen(point.request) and self._conditions(differ, value)
                yield self._report(point, proof, "escape", "a letter written as a filter escape (\\XX) is the same letter to "
                                   "the server, and the escape of another letter is not", bool(extra))
                return
        if may_widen(point.request):
            proof = self._conditions(differ, value)
            if proof:
                yield self._report(point, proof, "condition", "conditions added to the filter are evaluated", True)

    def _conditions(self, differ, value):
        def name():
            return "zq" + secrets.token_hex(4)
        always, never = lambda: f"{value})(objectClass=*", lambda: f"{value})(cn={name()}"
        not_never, not_always = lambda: f"{value})(!(cn={name()})", lambda: f"{value})(!(objectClass=*)"
        return self._pairs(differ, [lambda m=m, w=w: (m(), w) for m, w in (
            (always, True), (never, False), (not_always, False), (not_never, True), (never, False), (always, True),
            (not_never, True), (not_always, False))])

    @staticmethod
    def _pairs(differ, plan) -> Optional[tuple]:
        """(true payload, false payload, answer to false) when every step behaves as planned."""
        shown, differ.others = {}, []
        for make in plan:
            payload, want = make()
            resp = differ.expect(lambda: differ.get(payload), want)
            if resp is None:
                return None
            shown.setdefault(want, (payload, resp))
        if differ.expect(lambda: differ.ctx.send(differ.point.request), True) is None or not differ.stands():
            return None                                       # the page changes by itself
        return shown[True][0], shown[False][0], shown[False][1]

    def _report(self, point, proof, via, why, conditions):
        true, false, resp = proof
        request = point.build(false)
        return self.finding(
            url=request.url, point=point, request=request, response=resp, confidence="confirmed",
            title=f"LDAP injection in {point.name} (boolean-based)", steps=[point.build(true), point.request],
            evidence=f"Every pair agreed: {true!r} returns the original page, {false!r} does not: {why}.",
            description="The value is part of the text of an LDAP search filter or name."
                        + (" Conditions can be added, so attributes of the entry can be inferred one yes/no question at a time."
                           if conditions else " Whether whole conditions can be added was not shown."),
            detail={"via": via, "conditions": conditions, "true": true, "false": false})
