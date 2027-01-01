"""Is the anti-CSRF protection of a form request really checked?

``risk="state_changing"``: the operator's own form request is repeated, in the operator's own session, the way another
web site could make the browser send it: cookies and a simple content type, a foreign ``Origin`` and
``Referer``, no custom header. Two versions of it: the anti-CSRF token left out everywhere, and the
token replaced by another value of the same shape. A double-submit cookie stays, as a browser would send it.

"Accepted" means the same answer as the untouched request, line by line (status, redirect target and body without token
values). A redirect is followed once, because "saved" and "token expired" often redirect to the same page and differ only in
its message. Needed for a finding:

* the request depends on the session: without credentials the answer is different (that control is also a write attempt, which
  the server should refuse). When only lines of the page differ, they are compared with what differs on the home page
  with and without the session: a menu that says "Log out" or "Sign in" says nothing about this request,
* the forged request is accepted twice,
* a token exists in the request itself (one that only the operator's default headers add is not the form's) and is not
  needed or not compared; or there is no token at all and the session cookie was *seen* to be
  sent cross-site (``SameSite=None`` or no ``SameSite``).

``confirmed`` also needs the answer to tell success from the same page opened without a write; otherwise an application
that silently ignores the forged request looks the same, and the finding stays ``tentative``.

SameSite: ``Lax`` and ``Strict`` cookies are not sent with a cross-site form POST, so a token that is not checked is then a
missing second layer (low). Without the attribute Chrome treats the cookie as Lax (after two minutes) while
Firefox and Safari send it by default. A sibling subdomain counts as same-site, so Lax does not stop an attacker who controls one. The
attribute is read from ``Set-Cookie`` in the answers and in one request to the home page; if it is not seen there
the finding says so.

Requests beyond the two baselines: at most 15 (5 of them writes: 1 untouched, 1 without session, 3 forged), 1 when
there is neither a token nor a cookie that is sent cross-site. Not replayed: DELETE, and paths that read like a payment, a
deletion, a message to somebody, a password change, a login or a form that sends a mail (forgotten password, newsletter).
Only URL-encoded forms; JSON and multipart are left out. A token that works once makes the two baselines differ: nothing
is concluded then. Parallel checks on the same account can change the message shown after a redirect, which causes a miss.
"""
from __future__ import annotations

import re
import secrets
from typing import NamedTuple, Optional
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from ...analyzers.csrf_review import _is_csrf_name, _is_session_cookie, _parse_set_cookie
from ..compare import lines, normalise
from ..http import Req, Resp, is_credential
from ..model import Check, CheckInfo, encode_pairs
from ..registry import register

FOREIGN = "https://raven-cross-site.invalid"
_NEVER = re.compile(
    r"delet|remov|destroy|purge|erase|\bclose|deactivat|cancel|pay(?!load)|purchas|checkout|\border|charg|refund|transfer|withdraw"
    r"|invit|send|message|(?<!e)mail|share|publish|log-?in|log-?out|sign-?(?:in|out|up)|regist|password|passwd|reset"
    r"|forgot|recover|newsletter|subscri|2fa|otp", re.I)
# A long value with a digit: tokens, nonces and ids that are new in every page.
# "/" only counts inside quotes and not at the start, so that two different paths never look alike.
_TOKEN = re.compile(r"""(?<=["'])(?=[\w+/=-]{0,200}\d)[\w+=-][\w+/=-]{31,}(?=["'])|(?<![\w+=-])(?=[\w+=-]{0,200}\d)[\w+=-]{16,}""")
_STRICTNESS = {"none": 0, "unset": 1, "lax": 2, "strict": 3}
_SAMESITE = {
    "none": "the session cookie is SameSite=None, so browsers send it with cross-site requests",
    "unset": "the session cookie has no SameSite attribute: Firefox and Safari send it cross-site by default, Chrome only in the "
             "first two minutes after it was set",
    "lax": "the session cookie is SameSite=Lax, so browsers do not send it with a cross-site POST; an attacker needs a "
           "sibling subdomain or a GET version of the request",
    "strict": "the session cookie is SameSite=Strict, so only a page on the same site can send this request",
    "": "the SameSite attribute of the session cookie was not seen; look it up in the browser, because Lax or Strict "
        "stops a cross-site POST",
}


def cookie_pairs(header: str) -> dict:
    return dict(p.strip().split("=", 1) for p in header.split(";")[:200] if "=" in p)


def signature(resp: Resp) -> tuple:
    """What an answer says, without values that are new in every page."""
    body = _TOKEN.sub("#", normalise(resp.body))
    return resp.status, _TOKEN.sub("#", normalise(resp.header("location"))), frozenset(lines(body))


class Form(NamedTuple):
    """The operator's request split into what a browser sends by itself and what the page adds."""

    req: Req
    cookie: str
    fields: list
    query: list
    plain: tuple                  # headers that are neither credentials nor tokens
    tokens: tuple                 # names of the places that hold an anti-CSRF token

    @classmethod
    def of(cls, ctx, req: Req) -> Optional["Form"]:
        full = ctx.client.prepare(req)
        cookie = full.header("cookie")
        if req.method not in ("POST", "PUT", "PATCH") or req.content_type != "application/x-www-form-urlencoded" or not cookie:
            return None
        # With a bearer token or API key the browser does not authenticate by itself.
        if any(is_credential(k) and k.lower() != "cookie" and not _is_csrf_name(k) for k, _ in full.headers):
            return None
        u = urlsplit(req.url)
        fields, query = (parse_qsl(t, keep_blank_values=True) for t in (req.body, u.query))
        if _NEVER.search(u.path) or any(_NEVER.search(v) for k, v in fields + query if k.lower() in ("action", "do", "op", "cmd", "_method")):
            return None
        if any(k.lower() == "_method" for k, _ in fields):
            return None
        plain = tuple((k, v) for k, v in full.headers if not is_credential(k) and not _is_csrf_name(k)
                      and not k.lower().startswith("sec-") and k.lower() not in ("origin", "referer", "x-requested-with"))
        tokens = tuple(dict.fromkeys(k for k, v in [*fields, *query, *req.headers] if v and _is_csrf_name(k)))
        return cls(req, cookie, fields, query, plain, tokens)

    def with_tokens(self, change) -> Req:
        """The request with ``change(value)`` in place of each token in its query and body; None leaves it out."""
        def put(pairs):
            new = [(k, change(v) if v and _is_csrf_name(k) else v) for k, v in pairs]
            return [(k, v) for k, v in new if v is not None]
        u = urlsplit(self.req.url)
        query = encode_pairs(put(self.query)) if any(_is_csrf_name(k) for k, _ in self.query) else u.query
        return self.req.with_(url=urlunsplit((u.scheme, u.netloc, u.path, query, "")), body=encode_pairs(put(self.fields)))

    def forged(self, change) -> Req:
        """The request another site could send."""
        return self.with_tokens(change).with_(headers=self.plain + (
            ("Cookie", self.cookie), ("Origin", FOREIGN), ("Referer", FOREIGN + "/"), ("Sec-Fetch-Site", "cross-site")))


def other_token(value: str) -> str:
    """Another value of the same length and kind of characters."""
    sets = ("0123456789", "abcdef", "ABCDEF") if re.fullmatch(r"[\da-fA-F]+", value) else (
        "0123456789", "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ")

    def swap(c):
        pool = next((s for s in sets if c in s), "")
        return secrets.choice([x for x in pool if x != c]) if pool else c
    return "".join(map(swap, value[:4096]))


@register
class CsrfToken(Check):
    info = CheckInfo(
        id="csrf.token", title="Cross-site request forgery", scope="request", severity="medium", risk="state_changing",
        cwe="CWE-352", tags=("csrf", "session"), model="Burp Scanner, XSRFProbe",
        remediation="Bind an unpredictable token to the session and refuse every state-changing request whose token is missing or "
                    "different, or check Origin and Sec-Fetch-Site on the server. Set SameSite=Lax or Strict on the session "
                    "cookie as a second layer.",
        references=("https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
                    "https://portswigger.net/web-security/csrf"))

    def run_request(self, ctx, req, baseline):
        form = Form.of(ctx, req) if ctx.allows_risk("state_changing") else None
        learned = ctx.baseline(req) if form else None
        if learned is None or not learned.stable_status or not 200 <= learned.status < 400 or len(learned.samples) < 2 \
                or len({signature(s) for s in learned.samples}) != 1:
            return
        samesite, cookie = self._samesite(ctx, form, learned.samples)
        if not form.tokens and samesite not in ("none", "unset"):
            return

        session = req.with_(headers=form.plain + (("Cookie", form.cookie),), body="")

        def landing(resp: Resp) -> Optional[str]:
            """Where a redirect leads when it stays on this origin."""
            if not 300 <= resp.status < 400 or not resp.header("location"):
                return None
            url = urljoin(req.url, resp.header("location"))
            return url if urlsplit(url)[:2] == urlsplit(req.url)[:2] else None

        def look(url: str, credentials: bool = True) -> Resp:
            keep = session if credentials else session.with_header("Cookie", None)
            return ctx.send(keep.with_(method="GET", url=url), identity=False)

        def outcome(sent: Req, credentials: bool = True, **kw) -> tuple:
            resp = ctx.send(sent, **kw)
            url = landing(resp) if resp.ok else None
            return resp, signature(resp), signature(look(url, credentials)) if url else ()

        page = landing(learned.samples[0])
        if page:
            look(page)                                         # shows, and so clears, the messages of the baselines
        accepted, *wanted = outcome(req)
        if wanted[0] != signature(learned.samples[0]):
            return
        quiet = look(page or req.url)
        # Nothing to compare an answer with when a plain GET fails: a data answer counts as one, a page does not.
        tells = signature(quiet) != (wanted[1] or wanted[0]) if 200 <= quiet.status < 300 else not accepted.is_html
        anonymous = req.with_(headers=tuple(h for h in req.headers if not is_credential(h[0]) and not _is_csrf_name(h[0])))
        refused, *without = outcome(anonymous, False, identity=False)
        if not refused.ok or refused.status == 429 or refused.status >= 500 or without == wanted:
            return                                             # the same for everybody: no session to ride on
        # Status and target alike: the session may only change the page around the answer.
        changed = frozenset().union(*(a[2] ^ b[2] for a, b in zip(without, wanted) if a and b))
        if [s[:2] for s in without] == [s[:2] for s in wanted] and changed <= self._frame(req, look):
            return

        plans = (("is not needed", lambda v: None), ("is not compared", other_token)) if form.tokens else (
            ("does not exist", lambda v: v),)
        for what, change in plans:
            forged = form.forged(change)
            resp, *got = outcome(forged, identity=False)
            if got != wanted:
                continue
            if outcome(form.forged(change), identity=False)[1:] != tuple(wanted):
                return
            yield self._report(req, form, forged, resp, what, samesite, cookie, tells, refused.status)
            return

    @staticmethod
    def _frame(req, look) -> frozenset:
        """Lines of the home page that differ with and without the session."""
        u = urlsplit(req.url)
        mine, public = (look(f"{u.scheme}://{u.netloc}/", credentials) for credentials in (True, False))
        return signature(mine)[2] ^ signature(public)[2] if mine.status == public.status == 200 else frozenset()

    @staticmethod
    def _samesite(ctx, form: Form, samples) -> tuple:
        """(attribute, cookie name) of the strictest session cookie seen, ("", "") when none was."""
        names = {n for n in cookie_pairs(form.cookie) if not _is_csrf_name(n)}
        session = {n for n in names if _is_session_cookie(n) or is_credential(n)} or names

        def seen(resps):
            found = [_parse_set_cookie(v[:8192]) for r in resps for v in r.header_all("set-cookie")[:50]]
            found = [(attr, name) for name, attr in found if name in session]
            return max(found, key=lambda f: _STRICTNESS[f[0]], default=("", ""))

        hit = seen(samples)
        if not hit[1]:
            u = urlsplit(form.req.url)
            # Without the cookie: a server sets the session cookie for a visitor who has none.
            hit = seen([ctx.send(Req(f"{u.scheme}://{u.netloc}/", headers=form.plain), identity=False)])
        return hit

    def _report(self, req, form, forged, resp, what, samesite, cookie, tells, refused):
        token = ", ".join(form.tokens)
        subject = f"The anti-CSRF token ({token}) {what}" if form.tokens else "The form has no anti-CSRF token"
        how = {"is not needed": "left out", "is not compared": "replaced by another value"}.get(what, "")
        return self.finding(
            url=req.url, request=forged, response=resp, steps=[form.with_tokens(lambda v: "YOUR-TOKEN")],
            param=form.tokens[0] if form.tokens else "", point_kind="form",
            severity="low" if samesite in ("lax", "strict") else "medium", confidence="confirmed" if tells else "tentative",
            title="Anti-CSRF token is not checked" if form.tokens else "Form request without CSRF protection",
            evidence=f"{subject}: sent twice with a foreign Origin" + (f" and the token {how}" if how else "")
                     + f", the request got the same answer as the untouched one ({resp.status}). Without the session the answer "
                     f"was different ({refused}). SameSite: {_SAMESITE[samesite]}.",
            description="Another web site can make a signed-in visitor's browser send this request."
                        + ("" if tells else " The answer does not say whether the change was made, so check by hand that the "
                                            "forged request had an effect."),
            detail={"token": what if form.tokens else "none", "token_names": list(form.tokens), "samesite": samesite or "not seen",
                    "cookie": cookie, "answer_shows_success": tells})
