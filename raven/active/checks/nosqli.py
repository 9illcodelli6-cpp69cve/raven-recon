"""NoSQL injection (MongoDB style): operator objects, server-side JavaScript and error messages.

The technique follows NoSQLMap. ``name=x`` becomes ``name[$in][]=x`` in a query or form (parsed into
an object by qs, PHP, Rack ...) or ``{"name": {"$in": ["x"]}}`` in JSON.

What is sent depends on what it could do. An operator that *widens* a filter (``$ne``, ``$nin``) in
front of an update or delete would hit every document, the same problem as ``OR 1=1`` in SQL. So:

* When the value already selects something, only ``$eq`` and ``$in`` are used. They cannot match
  more than the original request and prove the same thing.
* ``$ne``/``$nin`` are used only when the original request matches nothing (a failed login, an empty
  search), and only on a GET or on a POST whose path reads like a login or search.
* JavaScript conditions are joined with ``&&``, never ``||``.

Requests per insertion point without a finding: operator 2, error 2 (1 for path, cookie and header
points), where usually 1-4 and at most 7 (18 when the page answers at random). A hit adds at most 11, 4
and 15. Three more answers to the untouched request, shared by all its points, are learned once an input matters. An API may offer these operators on purpose (Feathers does): then the question is whether they
bypass a restriction.
"""
from __future__ import annotations

import html
import json
import re
import secrets
from dataclasses import replace
from typing import Optional
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from ...analyzers.error_leak import scan_errors
from ..compare import Baseline
from ..http import Req, Resp
from ..model import Check, CheckInfo, _json_paths, encode_pairs, json_path_label, json_set
from ..registry import register
from .sqli import Context, Differ, Unstable, may_widen, prove, rnd, unreflect

REFERENCES = (
    "https://portswigger.net/web-security/nosql-injection",
    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
    "07-Input_Validation_Testing/05.6-Testing_for_NoSQL_Injection",
)
REMEDIATION = ("Accept only the expected scalar type (reject objects and arrays, or cast to string) before the value "
               "reaches a query, and do not build $where or other server-side JavaScript from input.")
_INT = re.compile(r"-?\d{1,15}")


def token() -> str:
    return "zq" + secrets.token_hex(4)


class Operand:
    """Puts a scalar or an operator object at an insertion point, which ``point.build`` cannot do."""

    def __init__(self, point):
        self.point, self.original = point, point.value
        req = point.request
        if point.kind == "json":
            self._doc = json.loads(req.body)
            self._path, self.original = next((p, v) for p, v in _json_paths(self._doc)
                                             if p and json_path_label(p) == point.name)
        else:
            self._pairs = parse_qsl(urlsplit(req.url).query if point.kind == "query" else req.body,
                                    keep_blank_values=True)

    @classmethod
    def at(cls, point) -> Optional["Operand"]:
        if point.kind not in ("query", "form", "json"):
            return None
        out = cls(point)
        return None if out.original is None or isinstance(out.original, bool) else out

    def other(self):
        """A random value of the same type."""
        if isinstance(self.original, str):
            return token()
        return secrets.randbelow(10 ** 9) + 10 ** 9

    def request(self, value) -> Req:
        req = self.point.request
        if self.point.kind == "json":
            return req.with_(body=json.dumps(json_set(self._doc, self._path, value), ensure_ascii=False))
        name = self.point.name
        if isinstance(value, dict):
            (op, arg), = value.items()
            new = [(f"{name}[{op}][]", str(v)) for v in arg] if isinstance(arg, list) else [(f"{name}[{op}]", str(arg))]
        else:
            new = [(name, str(value))]
        at = self._pairs.index((name, self.point.value))
        text = encode_pairs(self._pairs[:at] + new + self._pairs[at + 1:])
        if self.point.kind == "form":
            return req.with_(body=text)
        u = urlsplit(req.url)
        return req.with_(url=urlunsplit((u.scheme, u.netloc, u.path, text, "")))

    def clean(self, resp: Resp, value) -> Resp:
        """Undo the echo of what was sent, so only the effect on the query is compared."""
        if isinstance(value, dict):
            echoes = ["[object Object]", json.dumps(value), json.dumps(value, separators=(",", ":")), str(value)]
        else:
            echoes = [str(value)]
        body = resp.body
        for echo in echoes:
            body = unreflect(body, echo, self.point.value)
        return replace(resp, body=body)


@register
class NoSqlOperator(Check):
    """Operators in the value are evaluated: $eq/$in (and $ne/$nin) behave as MongoDB defines them."""

    info = CheckInfo(
        id="nosqli.operator", title="NoSQL operator injection", severity="high", cwe="CWE-943",
        tags=("injection", "nosqli"), model="NoSQLMap", remediation=REMEDIATION, references=REFERENCES)

    def run_point(self, ctx, point, baseline):
        operand, differ = Operand.at(point), Differ.learn(ctx, point)
        if operand is None or differ is None:
            return

        def get(value) -> Resp:
            return operand.clean(ctx.send(operand.request(value)), value)

        def holds(value, want: bool) -> bool:
            """Whether ``value`` gives the original page (``want``) or another one."""
            resp = differ.expect(lambda: get(value), want)
            # A server that fails is no answer to a valid operator. An invented one may well end in a 500.
            return resp is not None and (resp.status < 500 or next(iter(value)) not in ("$eq", "$in"))

        value, other = operand.original, operand.other
        wrong = other()
        first = differ.through(lambda: get(wrong))
        if not first.ok or first.status == 429 or first.status >= 500:
            return
        selects = differ.matters(lambda: first)
        if selects:
            # The value selects something. Forms with the right value must keep the page, forms
            # with a wrong one must not; an invented operator separates evaluation from an
            # application that just takes the inner value.
            plan = (({"$in": [value]}, True), ({f"${token()}": value}, False), ({"$eq": other()}, False),
                    ({"$eq": value}, True), ({"$in": [other()]}, False), ({"$in": [other(), value]}, True),
                    ({"$eq": value}, True), ({"$eq": other()}, False))
            if not all(holds(sent, want) for sent, want in plan + plan[1:5]) or not differ.stands():
                return
            shown, controls = plan[0][0], [plan[4][0], plan[1][0]]
            how = ("$eq and $in with the original value return the original page; with a random value, or with an "
                   "invented operator, they do not")
            resp = None
        else:
            if not may_widen(point.request):
                return
            shown = {"$ne": other()}
            resp = differ.expect(lambda: get(shown), False)
            if resp is None or resp.status >= 400:
                return
            controls = [{"$eq": other()}, {"$in": [other()]}]
            plan = ((controls[0], False), ({"$nin": [other()]}, True), (controls[1], False),
                    ({"$ne": other()}, True), ({"$nin": [other()]}, True), ({"$eq": other()}, False))
            for sent, wide in plan + plan[2:]:
                r = differ.expect(lambda: get(sent), not wide)
                if r is None or (wide and r.status != resp.status):
                    return
            if not differ.stands() or Baseline([resp]).same(get({f"${token()}": other()})):
                return                                # any object at all has this effect
            how = ("$ne and $nin with a random value match documents although the original request matched none; "
                   "$eq and $in with a random value still match none")
        request = operand.request(shown)
        yield self.finding(
            url=request.url, point=point, request=request, response=resp, confidence="confirmed",
            title=f"NoSQL operator injection in {point.name}", steps=[operand.request(c) for c in controls],
            evidence=f"{how}. Sent: {json.dumps(shown)} as {point.label()}.",
            description="An object sent in place of a plain value reaches the query as an operator, so a filter "
                        "such as a password comparison can be turned into one that always matches.",
            detail={"dbms": "MongoDB-compatible", "operator": next(iter(shown)), "widened": not selects})


# ── nosqli.error ─────────────────────────────────────────────────────────────

_JS_ERROR = re.compile(r"SyntaxError|unterminated string literal|JSInterpreterFailure", re.I)


def mongo_js_error(resp: Resp) -> str:
    """Excerpt when MongoDB reports that the JavaScript of a query does not parse."""
    body = html.unescape(resp.body[:200_000])
    if not _JS_ERROR.search(body):
        return ""
    hit = next((s for s in scan_errors(body) if s.detail.get("technology") == "MongoDB"), None)
    if hit:
        return hit.evidence[:240]
    m = re.search(r"JSInterpreterFailure|\$where", body)
    return " ".join(body[max(0, m.start() - 80): m.end() + 120].split()) if m else ""


@register
class NoSqlError(Check):
    """MongoDB complains about our invented operator, or about a quote inside a $where script."""

    info = CheckInfo(
        id="nosqli.error", title="NoSQL injection (database error)", severity="high", cwe="CWE-943",
        tags=("injection", "nosqli"), model="NoSQLMap", remediation=REMEDIATION, references=REFERENCES)

    def run_point(self, ctx, point, baseline):
        operand = Operand.at(point)
        if operand is not None:
            found = self._operator(ctx, point, operand)
            if found:
                yield found
                return
        found = self._script(ctx, point, baseline)
        if found:
            yield found

    def _operator(self, ctx, point, operand):
        def rejected(prefix):
            name = token()
            req = operand.request({prefix + name: operand.original})
            resp = ctx.send(req)
            # The words around the random name come from the server, so an echo cannot match.
            m = re.search(rf"unknown (?:top level )?operator: ?\${name}|Can't use \${name} with \w{{1,40}}",
                          html.unescape(resp.body[:200_000]))
            return req, resp, m.group(0) if m else ""

        req, resp, text = rejected("$")
        if not text:
            return None
        control, _, clean = rejected("")
        if clean or not rejected("$")[2]:
            return None
        return self.finding(
            url=req.url, point=point, request=req, response=resp, steps=[control], confidence="confirmed",
            title=f"NoSQL operator injection in {point.name} (database error)",
            evidence=f"Twice, an invented operator was rejected by name: {text!r}. The same key without $ was not.",
            description="Operator objects sent in place of a plain value reach the query.",
            detail={"dbms": "MongoDB-compatible", "via": "operator"})

    def _script(self, ctx, point, baseline):
        broken = point.append("'\"")
        resp = ctx.send(broken)
        text = mongo_js_error(resp)
        if not text or mongo_js_error(baseline):
            return None
        # Escaped quotes are valid inside a JavaScript string, a subtraction outside one.
        for suffix in ("\\'\\\"", "-0")[:2 if _INT.fullmatch(point.value) else 1]:
            control = point.append(suffix)
            calm = ctx.send(control)
            if not calm.ok or mongo_js_error(calm):
                continue
            if not mongo_js_error(ctx.send(point.append(f"{rnd()}\"'"))) or mongo_js_error(ctx.send(control)):
                return None
            return self.finding(
                url=broken.url, point=point, request=broken, response=resp, steps=[control], confidence="confirmed",
                title=f"Server-side JavaScript injection in {point.name} (MongoDB error)",
                evidence=f"Unbalanced quotes break the JavaScript of the query twice, {suffix!r} does not. "
                         f"Error: {text}",
                description="The value is pasted into a $where (or similar) script.",
                detail={"dbms": "MongoDB", "via": "javascript"})
        return None


# ── nosqli.where ─────────────────────────────────────────────────────────────

NUMBER = Context("number", "{v} && {c}")
SINGLE = Context("single-quoted string", "{v}' && {c} && '5'=='5")
DOUBLE = Context("double-quoted string", '{v}" && {c} && "5"=="5')


@register
class NoSqlWhere(Check):
    """The page follows a JavaScript condition placed in the parameter ($where style)."""

    info = CheckInfo(
        id="nosqli.where", title="Server-side JavaScript injection (boolean-based)", severity="high",
        cwe="CWE-943", tags=("injection", "nosqli"), model="NoSQLMap", remediation=REMEDIATION,
        references=REFERENCES)

    def run_point(self, ctx, point, baseline):
        value, differ = point.value, Differ.learn(ctx, point)
        if differ is None:
            return
        if not differ.matters(lambda: differ.get(f"{value}'\"{rnd()}")):
            return
        for context in ([NUMBER] if _INT.fullmatch(value) else []) + [SINGLE, DOUBLE]:
            def holds(cond, c=context):
                return differ.same(differ.get(c.render(value, cond)))

            try:
                proof = prove(differ, lambda cond, c=context: c.render(value, cond), cond="{}=={}")
            except Unstable:
                return
            if proof is None:
                continue
            # Other languages know && and == too; typeof on an undeclared name is JavaScript only.
            name = token()
            if not holds(f"typeof {name}=='undefined'") or holds(f"typeof {name}=='object'"):
                return
            engine = "MongoDB" if holds("typeof ISODate=='function'") else "server-side JavaScript"
            request = point.build(proof.false)
            yield self.finding(
                url=request.url, point=point, request=request, response=proof.response, confidence="confirmed",
                title=f"Server-side JavaScript injection in {point.name}",
                steps=[point.build(proof.true), point.request],
                evidence=f"6 of 6 random pairs agree: {proof.true!r} returns the original page, {proof.false!r} does "
                         f"not ({proof.why}). Context: {context.name}. Engine: {engine}.",
                description="The value is pasted into JavaScript that the server or its database evaluates.",
                detail={"dbms": engine, "context": context.name, "true": proof.true, "false": proof.false})
            return
