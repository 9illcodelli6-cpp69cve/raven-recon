"""OAuth 2.0 / OpenID Connect: how an authorization server validates the authorization request.

The checks start only from an authorization request: a URL with ``response_type``, ``client_id`` and
``redirect_uri`` that is the scanned request itself, or the redirect or a link of the scanned page (the site's
own login start). Nobody is logged in, no form is submitted, no code is exchanged and no redirect is followed.

``oauth.redirect_uri`` changes only ``redirect_uri``. First a wholly foreign URI under the reserved ``.example``
TLD. If the server sends the browser there, that is the finding. If it is refused, its refusal is the control
for the usual validation slips: registered name as host prefix, userinfo or query, a backslash, ``localhost.``
as prefix, two ``redirect_uri`` parameters, a subdomain, localhost, plain http, another path, ``/../``. A
variant counts when the server redirects to it (*confirmed*), or shows the registered client's login page
carrying our URI where the foreign URI got an error (*firm*: the server may still validate after the login).
When a login page is in the way, the same request with ``prompt=none`` asks for an immediate answer. One finding
per client, rated by the worst variant. At most 14 requests against a strict server, about 24 against a lax one.

``oauth.missing_state_pkce`` sends nothing: the login start, sampled twice, has no ``state`` (or the same
``state`` for two anonymous visitors) and neither PKCE nor ``nonce``.

``oauth.pkce_downgrade``: a request made with S256 is also accepted without the challenge or with ``plain``. A bogus
challenge method must be refused first, which shows that the server judges PKCE at this step. Whether the
*token* endpoint catches the downgrade needs a real login and is left to the operator. At most 10 requests.

``oauth.metadata`` reads the discovery document (at most 4 requests, shared with the previous check) and hands it to
``raven.analyzers.oauth_oidc``.

Limits: servers that ask for a login before they look at ``redirect_uri`` give no answer without a session;
signed or pushed requests (``request``, ``request_uri``) are skipped; ``endswith("site.com")`` slips cannot be
tested with a reserved name.
"""
from __future__ import annotations

import html
import json
import re
from typing import NamedTuple, Optional
from urllib.parse import parse_qsl, quote, unquote, urljoin, urlsplit, urlunsplit

from ...analyzers.html_forms import extract_page
from ...analyzers.oauth_oidc import analyze_discovery
from ...analyzers.redirects import parse_location
from ..compare import Baseline
from ..http import Req, Resp
from ..model import SEVERITIES, Check, CheckInfo, encode_pairs
from ..registry import register
from .redirect import navigations, parse_page, token

MAX_TEXT = 300_000
_NEEDED = ("response_type", "client_id", "redirect_uri")
# Answers a server gives only after it accepted client and redirect_uri.
_LOGIN_ERRORS = frozenset(("login_required", "interaction_required", "consent_required",
                           "account_selection_required", "access_denied"))
_GRANTS = frozenset(("code", "access_token", "id_token"))
_WELL_KNOWN = "/.well-known/openid-configuration"
_WELL_KNOWN_OAUTH = "/.well-known/oauth-authorization-server"
_BCP = "https://www.rfc-editor.org/rfc/rfc9700"
_LABS = "https://portswigger.net/web-security/oauth"


# ── finding the authorization request ────────────────────────────────────────

def params_of(url: str) -> dict:
    """First value per query parameter."""
    return dict(reversed(parse_qsl(urlsplit(url).query, keep_blank_values=True)))


def is_authorization(url: str) -> bool:
    try:
        u, p = urlsplit(url), params_of(url)
    except ValueError:
        return False
    return u.scheme in ("http", "https") and all(p.get(k) for k in _NEEDED)


def authorization_urls(req: Req, resp: Resp) -> list:
    """``(url, how)`` with ``how`` = request | redirect | link. At most three, one per server and client."""
    if is_authorization(req.url):
        return [(req.url, "request")] if req.method == "GET" else []
    found = [(raw, "redirect") for _, raw in navigations(resp, "response_type=")]
    if resp.is_html and "redirect_uri" in resp.body[:MAX_TEXT]:
        found += [(raw, "link") for label, raw in parse_page(resp.body).links if label.split()[0] in ("a", "area")]
    out: dict = {}
    for raw, how in found:
        try:
            url = urljoin(req.url, raw.strip())
        except ValueError:
            continue
        if is_authorization(url):
            out.setdefault((url.split("?")[0], params_of(url)["client_id"]), (url, how))
    return list(out.values())[:3]


def _first_time(ctx, check_id: str, url: str) -> bool:
    """False when this scan already handled the same server, client and redirect_uri (login links repeat)."""
    p = params_of(url)
    key = (check_id, url.split("?")[0], p.get("client_id"), p.get("redirect_uri"))
    with ctx._lock:
        seen = ctx.__dict__.setdefault("_oauth_seen", set())
        fresh = key not in seen
        seen.add(key)
    return fresh


# ── one authorization request and its normal answer ──────────────────────────

def _forms(uri: str) -> list:
    """How a page may spell ``uri``, for blanking it before a comparison."""
    once = quote(uri, safe="")
    return list(dict.fromkeys((uri, html.escape(uri), uri.replace("/", "\\/"), quote(uri, safe="/"), quote(uri, safe=":/"),
                               once, once.lower(), quote(once, safe=""))))


def carries(resp: Resp, uri: str) -> bool:
    """True when the page or its redirect holds ``uri``, in whatever encoding."""
    text = resp.body[:MAX_TEXT] + "\n" + resp.header("location")[:8192]
    for _ in range(4):
        if uri in text or uri in text.replace("\\/", "/"):
            return True
        text = unquote(html.unescape(text))
    return False


def landing(url: str, resp: Resp, uri: str, form_post: bool = False) -> Optional[tuple]:
    """``(shown target, parameters)`` when ``resp`` sends the browser to ``uri`` as a browser resolves it."""
    want = parse_location(url, uri)
    bare = re.split(r"[?#]", uri, maxsplit=1)[0]
    needle = want.host if want.is_http else bare
    if not needle:
        return None
    for _, raw in navigations(resp, needle):
        t = parse_location(url, raw)
        if want.is_http:
            same = t.is_http and (t.scheme, t.host, t.effective_port, t.path) == (
                want.scheme, want.host, want.effective_port, want.path)
        else:
            same = re.split(r"[?#]", raw, maxsplit=1)[0] == bare
        if same:
            tail = (t.query or "", t.fragment or "") if t.is_http else re.split(r"[?#]", raw)[1:]
            return t.display, {k: v for part in tail for k, v in parse_qsl(part, keep_blank_values=True)}
    if form_post and resp.is_html and resp.status == 200:       # response_mode=form_post: a form the browser submits
        for form in extract_page(resp.body, base_url=url).forms:
            t = parse_location(url, form.action)
            fields = {f.name: f.value for f in form.fields}
            if t.is_http and t.key[:4] == want.key[:4] and fields.keys() & (_GRANTS | {"error"}):
                return t.display, fields
    return None


class Hit(NamedTuple):
    req: Req
    resp: Resp
    how: str            # redirect | page
    target: str
    granted: bool       # a code, or an error that is only given to an accepted client


class Flow:
    """An authorization request, the normal answer to it, and the judgement of other answers."""

    def __init__(self, ctx, url: str):
        self.ctx, self.url = ctx, url
        self.pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True)
        self.params = params_of(url)
        self.uri = self.params["redirect_uri"]
        self.form_post = self.params.get("response_mode", "").lower() == "form_post"
        self.base: Optional[Baseline] = None
        self.error, self.lands = "", False
        if not ctx.client.allows(url) or self.params.keys() & {"request", "request_uri"}:
            return
        learned = ctx.baseline(Req(url))
        if learned is None or not 200 <= learned.status < 400:
            return
        self.base = Baseline(learned.samples, _forms(self.uri))
        self.places = [self._place(r) for r in learned.samples]
        hit = landing(url, learned.samples[0], self.uri, self.form_post)
        if hit:
            self.lands, self.error = True, hit[1].get("error", "")

    def request(self, drop=(), **changes) -> Req:
        """The same request with parameters replaced (a list value repeats the parameter), added or dropped."""
        pairs, todo = [], dict(changes)
        for k, v in self.pairs:
            if k in drop or k in changes and k not in todo:
                continue
            new = todo.pop(k, v)
            pairs += [(k, x) for x in (new if isinstance(new, list) else [new])]
        u = urlsplit(self.url)
        return Req(urlunsplit((u.scheme, u.netloc, u.path, encode_pairs(pairs + list(todo.items())), "")))

    def _place(self, resp: Resp) -> tuple:
        """Where a redirect goes: host, path segments, parameter names, client-side route."""
        where = resp.header("location")
        if not 300 <= resp.status < 400 or not where:
            return ()
        t = parse_location(self.url, where)
        names = frozenset(k for k, _ in parse_qsl(t.query or "", keep_blank_values=True))
        return t.host, tuple(t.path.split("/")), names, (t.fragment or "").split("?")[0]

    def alike(self, resp: Resp, uri: str = "") -> bool:
        """True when ``resp`` is the page (login, consent) that the original request gets."""
        if self.lands or not resp.ok or resp.status != self.base.status or resp.content_type != self.base.content_type:
            return False
        got = self._place(resp)
        if got:
            first = self.places[0]
            # A path segment that differs between two normal answers is a per-request id.
            return bool(first) and got[0] == first[0] and got[2:] == first[2:] and len(got[1]) == len(first[1]) and all(
                g == f or any(len(p[1]) != len(first[1]) or p[1][i] != f for p in self.places if p)
                for i, (g, f) in enumerate(zip(got[1], first[1])))
        return not self.places[0] and self.base.ratio(resp, _forms(uri) if uri else ()) >= 0.9

    def _granted(self, answer: dict) -> bool:
        error = answer.get("error", "")
        return bool(answer.keys() & _GRANTS) or error in _LOGIN_ERRORS or bool(error) and error == self.error

    def lands_on(self, req: Req, resp: Resp, uri: str) -> Optional[Hit]:
        got = landing(self.url, resp, uri, self.form_post)
        return Hit(req, resp, "redirect", got[0], self._granted(got[1])) if got else None

    def accepts(self, values: list, uri: str) -> Optional[Hit]:
        """Is ``uri`` accepted when ``values`` are sent as redirect_uri? Needs a server that refuses a foreign one."""
        req = self.request(redirect_uri=values)
        resp = self.ctx.send(req)
        hit = self.lands_on(req, resp, uri)
        if hit or not self.alike(resp, uri):
            return hit
        quiet = self.request(redirect_uri=values, prompt="none")
        hit = self.lands_on(quiet, self.ctx.send(quiet), uri)
        if hit:
            return hit
        # With two parameters the page shows both, so it does not tell which one counts.
        return Hit(req, resp, "page", uri, True) if len(values) == 1 and carries(resp, uri) else None


# ── redirect_uri ─────────────────────────────────────────────────────────────

class Variant(NamedTuple):
    label: str
    severity: str
    make: object        # marker -> (values to send, URI that must not be accepted)


def _foreign(mark: str) -> str:
    return f"https://{mark}.example/cb"


def variants(uri: str) -> list:
    """Validation slips to try for a registered http(s) ``uri``, most serious first."""
    u = urlsplit(uri)
    scheme, host, path = u.scheme, u.hostname or "", u.path or "/"
    bare = f"{scheme}://{u.netloc}{path}"

    def one(template):
        return lambda m: ([template.replace("%m", m)], template.replace("%m", m))

    out = [
        Variant("registered host as prefix of another domain", "high", one(f"{scheme}://{host}.%m.example{path}")),
        Variant("registered host as userinfo", "high", one(f"{scheme}://{host}@%m.example{path}")),
        Variant("registered URI in the query of another host", "high", one(f"{scheme}://%m.example/?{bare}")),
        Variant("backslash before @", "high", one(f"{scheme}://%m.example\\@{host}{path}")),
        Variant("localhost as prefix of another domain", "high", one(f"http://localhost.%m.example{path}")),
        Variant("second redirect_uri parameter", "high", lambda m: ([uri, _foreign(m)], _foreign(m))),
        Variant("first of two redirect_uri parameters", "high", lambda m: ([_foreign(m), uri], _foreign(m))),
    ]
    local = host == "localhost" or host.startswith("127.") or ":" in host
    if not local and not re.fullmatch(r"[\d.]+", host):
        out.append(Variant("any subdomain", "medium", one(f"{scheme}://%m.{u.netloc.rpartition('@')[2]}{path}")))
    if scheme == "https":
        out.append(Variant("plain http", "low", one(f"http://{host}{path}")))
    if not local:
        out.append(Variant("localhost", "low", one("http://localhost/%m")))
    out.append(Variant("any path on the registered host", "low", one(f"{scheme}://{u.netloc}/%m")))
    if path.strip("/"):
        out += [Variant("anything below the registered path", "info", one(f"{bare.rstrip('/')}/%m")),
                Variant("../ out of the registered path", "low", one(f"{bare.rstrip('/')}/../%m"))]
    return out


_IMPACT = {
    "high": "An attacker sends the victim a link with this redirect_uri; the authorization code or token of a victim "
            "who is logged in goes to the attacker's host.",
    "medium": "The code or token goes to any subdomain of the client, so one subdomain the attacker can take over or "
              "inject script into is enough to steal it.",
    "low": "Not a takeover by itself. It becomes one together with an open redirect, a page that leaks its URL, or "
           "a listener on that place.",
    "info": "The registered URI is matched as a prefix, not exactly as RFC 9700 asks. Look for an open redirect or a page "
            "that leaks its URL below that path.",
}


@register
class RedirectUri(Check):
    info = CheckInfo(
        "oauth.redirect_uri", "OAuth authorization server accepts a redirect_uri that is not registered", scope="request",
        severity="high", cwe="CWE-601", tags=("oauth", "redirect", "auth"), model="Burp OAUTHScan, EsPReSSO",
        remediation="Compare redirect_uri with the registered values as exact strings (RFC 9700, section 2.1), refuse a "
                    "repeated parameter, and show an error page instead of redirecting when it does not match.",
        references=(_BCP, _LABS, "https://www.rfc-editor.org/rfc/rfc6749#section-10.6"))

    def run_request(self, ctx, req, baseline):
        for url, _ in authorization_urls(req, baseline):
            if _first_time(ctx, self.info.id, url):
                yield from self._test(Flow(ctx, url))

    def _test(self, flow):
        if flow.base is None:
            return
        foreign, extra = _foreign(token()), {}
        control = flow.request(redirect_uri=foreign)
        refusal = flow.ctx.send(control)
        if not refusal.ok:
            return
        hit = flow.lands_on(control, refusal, foreign)
        if not hit and flow.alike(refusal, foreign):
            # The same page as always: either nothing is checked or the check comes after the login.
            extra = {"prompt": "none"}
            quiet = flow.request(redirect_uri=foreign, **extra)
            hit = flow.lands_on(quiet, flow.ctx.send(quiet), foreign)
            if not hit:
                return
        if hit:
            again = _foreign(token())
            second = flow.request(redirect_uri=again, **extra)
            if flow.lands_on(second, flow.ctx.send(second), again):
                yield self._report(flow, hit, Variant("any foreign host", "high", None), Req(flow.url), [], True)
            return
        if not parse_location(flow.url, flow.uri).is_http:
            return                      # custom schemes of apps: only the wholly foreign URI makes sense
        accepted = []
        for v in variants(flow.uri):
            if v.label.startswith("anything below") and any(a.label.startswith("any path") for a, _ in accepted):
                break                   # every path is accepted: the rest adds nothing
            if v.label.startswith("../") and not any(a.label.startswith("anything below") for a, _ in accepted):
                break                   # not a prefix match
            got = flow.accepts(*v.make(token()))
            if got and (got.granted or v.severity == "high"):
                accepted.append((v, got))
                if v.severity == "high" and got.granted:
                    break
        if not accepted:
            return
        accepted.sort(key=lambda a: -SEVERITIES.index(a[0].severity if a[1].granted else "medium"))
        v, hit = accepted[0]
        again = flow.accepts(*v.make(token()))
        last = _foreign(token())
        check = flow.request(redirect_uri=last)
        answer = flow.ctx.send(check)
        if not again or again.how != hit.how or flow.lands_on(check, answer, last) or flow.alike(answer, last):
            return
        yield self._report(flow, hit, v, control, accepted[1:], hit.how == "redirect", refusal)

    def _report(self, flow, hit, variant, control, others, confirmed, refusal=None):
        if hit.how == "redirect":
            shown = f"the server redirected to {hit.target[:200]}"
        else:
            shown = "the server showed the client's normal login page carrying this URI, not the error"
        also = [f"{v.label} ({v.severity})" for v, h in others if h.granted]
        severity, impact, title = variant.severity, _IMPACT[variant.severity], self.info.title
        if not hit.granted:
            severity, title = "medium", "OAuth authorization server redirects errors to an unregistered redirect_uri"
            impact = ("The server reports an error, but sends it (and the victim) to the unregistered URI: an open redirect on a "
                      "trusted login host. No code was offered.")
        endpoint = flow.url.split("?")[0]
        return self.finding(
            url=endpoint, param="redirect_uri", point_kind="query", request=hit.req, response=hit.resp, severity=severity,
            confidence="confirmed" if confirmed else "firm", title=title, steps=[control],
            evidence=f"Client {flow.params['client_id'][:80]!r}, {variant.label}: with "
                     f"redirect_uri={params_of(hit.req.url)['redirect_uri'][:200]} {shown}; repeated with a second value."
                     + (f" A wholly foreign redirect_uri was refused (HTTP {refusal.status})." if refusal else "")
                     + (f" Also accepted, one request each: {', '.join(also)}." if also else ""),
            description=impact + ("" if confirmed else " The login page alone does not prove it: the server may validate again "
                                                      "after the login. Finish the flow with your own test account."),
            detail={"client_id": flow.params["client_id"][:200], "variant": variant.label, "proof": hit.how,
                    "registered": flow.uri[:300], "also_accepted": also})


# ── login start ──────────────────────────────────────────────────────────────

@register
class MissingState(Check):
    info = CheckInfo(
        "oauth.missing_state_pkce", "OAuth login start is not bound to the browser (no state, PKCE or nonce)",
        scope="request", severity="low", cwe="CWE-352", tags=("oauth", "csrf", "auth"), model="Burp OAUTHScan, EsPReSSO",
        remediation="Create a random state per login attempt, tie it to the browser session and check it in the callback; "
                    "use PKCE (S256) as well.",
        references=(_BCP, "https://www.rfc-editor.org/rfc/rfc6749#section-10.12", _LABS))

    def run_request(self, ctx, req, baseline):
        if is_authorization(req.url):
            return                      # a captured request says nothing about how the client starts the login
        learned = ctx.baseline(req)
        samples = [dict(((u.split("?")[0], params_of(u)["client_id"]), (u, how)) for u, how in authorization_urls(req, r))
                   for r in (learned.samples if learned else ())]
        if len(samples) < 2:
            return
        cookies = req.header("cookie") or any(k.lower() == "cookie" for k, _ in ctx.client.headers)
        for key, (url, how) in samples[0].items():
            starts = [params_of(s[key][0]) for s in samples if key in s]
            if len(starts) < len(samples) or any(p.get("code_challenge") or p.get("nonce") or p.keys() & {"request", "request_uri"}
                                                 for p in starts):
                continue
            states = {p.get("state", "") for p in starts}
            if states == {""}:
                what = "no state parameter"
            elif len(states) == 1 and not cookies:
                what = "the same state value for two visitors without a session"
            else:
                continue
            if not _first_time(ctx, self.info.id, url):
                continue
            yield self.finding(
                url=req.url, request=req, response=baseline, param="state", point_kind=how,
                confidence="firm" if how == "redirect" else "tentative",
                evidence=f"The {how} to {key[0][:200]} (client {key[1][:80]!r}, response_type {starts[0]['response_type'][:40]!r}) "
                         f"has {what}, no code_challenge and no nonce, in {len(starts)} samples.",
                description="Without a value tied to the browser, the callback may accept a code from someone else's login "
                            "(login CSRF, account linking to the attacker's identity). Confirm that the callback accepts a code "
                            "that another browser obtained." + (
                                "" if how == "redirect" else " A script may add the value when the link is clicked: check in a browser."))


# ── metadata ─────────────────────────────────────────────────────────────────

_MARKERS = re.compile(r"protocol|oauth\d?|v\d[\d.]*|connect|openid.*|authori[sz]e|auth|authorization|login", re.I)


def metadata_urls(endpoint: str) -> list:
    """Where the discovery document of the server behind ``endpoint`` may be (at most four)."""
    u = urlsplit(endpoint)
    origin, segments = f"{u.scheme}://{u.netloc}", [s for s in u.path.split("/") if s]
    bases = ["/".join(segments[:i]) for i, s in enumerate(segments) if i and _MARKERS.fullmatch(s)]
    return [origin + _WELL_KNOWN, *(f"{origin}/{b}{_WELL_KNOWN}" for b in bases[:2]), origin + _WELL_KNOWN_OAUTH]


def _document(resp: Resp) -> dict:
    if resp.status != 200 or resp.body.lstrip()[:1] != "{":
        return {}
    try:
        doc = json.loads(resp.body)
    except (ValueError, RecursionError):
        return {}
    return doc if isinstance(doc, dict) and isinstance(doc.get("authorization_endpoint") or doc.get("issuer"), str) else {}


def metadata(ctx, endpoint: str) -> tuple:
    """``(url, document, response)`` of the first discovery document found, else empty values."""
    for url in metadata_urls(endpoint):
        got = ctx.baseline(Req(url), samples=1)         # cached: the checks share it
        doc = _document(got.samples[0]) if got else {}
        if doc:
            return url, doc, got.samples[0]
    return "", {}, None


# Analyzer signal -> severity of the advertised option. Everything else it reports is a hint, not a weakness.
_WEAK = {"plain-http-endpoint": "medium", "pkce-no-s256": "low", "issuer-mismatch": "low", "alg-none": "low",
         "pkce-plain-allowed": "info", "password-grant": "info", "implicit-grant": "info",
         "implicit-response-types": "info", "request-uri-unregistered": "info"}


@register
class Metadata(Check):
    info = CheckInfo(
        "oauth.metadata", "OAuth server metadata advertises weak options", scope="request", severity="low", cwe="CWE-1390",
        tags=("oauth", "auth", "config"), model="EsPReSSO",
        remediation="Offer only the code flow with PKCE S256, signed tokens and https endpoints; switch off the implicit and "
                    "password grants.",
        references=(_BCP, "https://www.rfc-editor.org/rfc/rfc8414",
                    "https://openid.net/specs/openid-connect-discovery-1_0.html"))

    def run_request(self, ctx, req, baseline):
        if urlsplit(req.url).path.endswith((_WELL_KNOWN, _WELL_KNOWN_OAUTH)):
            yield from self._review(ctx, req.url, _document(baseline), baseline)
            return
        for url, _ in authorization_urls(req, baseline):
            endpoint = url.split("?")[0]
            if ctx.client.allows(endpoint) and _first_time(ctx, self.info.id, endpoint):
                yield from self._review(ctx, *metadata(ctx, endpoint))

    def _review(self, ctx, url, doc, resp):
        if not doc or not _first_time(ctx, "oauth.metadata.document", url):
            return
        weak = [(s.kind.rpartition("discovery.")[2], s) for s in analyze_discovery(doc, source_url=url)]
        weak = [(_WEAK[k], k, s) for k, s in weak if k in _WEAK]
        if not weak:
            return
        weak.sort(key=lambda w: -SEVERITIES.index(w[0]))
        yield self.finding(
            url=url, request=Req(url), response=resp, severity=weak[0][0], confidence="firm",
            evidence="; ".join(f"{k}: {s.evidence or s.location}" for _, k, s in weak),
            description="Read from the discovery document only. Whether a given client may really use these options was not "
                        "tested.",
            detail={"options": [{"option": k, "severity": sev, "location": s.location, "evidence": s.evidence}
                                for sev, k, s in weak],
                    "registration_endpoint": bool(doc.get("registration_endpoint"))})


# ── PKCE ─────────────────────────────────────────────────────────────────────

@register
class PkceDowngrade(Check):
    info = CheckInfo(
        "oauth.pkce_downgrade", "OAuth authorization server does not insist on PKCE S256", scope="request", severity="low",
        cwe="CWE-757", tags=("oauth", "auth"), model="EsPReSSO",
        remediation="Require code_challenge with S256 for this client, and refuse a code_verifier at the token endpoint for "
                    "a code that was issued without a challenge (RFC 9700, section 2.1.1).",
        references=(_BCP, "https://www.rfc-editor.org/rfc/rfc7636"))

    def run_request(self, ctx, req, baseline):
        for url, _ in authorization_urls(req, baseline):
            p = params_of(url)
            if "code" in p["response_type"].split() and p.get("code_challenge") and p.get("code_challenge_method") == "S256" \
                    and ctx.client.allows(url) and _first_time(ctx, self.info.id, url):
                yield from self._test(ctx, Flow(ctx, url))

    def _test(self, ctx, flow):
        if flow.base is None or flow.lands and flow.error and flow.error not in _LOGIN_ERRORS:
            return

        def accepted(req):
            """None when refused, else the kind of proof."""
            resp = ctx.send(req)
            hit = flow.lands_on(req, resp, flow.uri)
            if hit:
                return "code" if "code" in landing(flow.url, resp, flow.uri, flow.form_post)[1] else \
                    "redirect" if hit.granted else None
            return "page" if flow.alike(resp) else None

        control = flow.request(code_challenge_method="rvn" + token()[-6:])
        judged = accepted(control) is None
        names = ("code_challenge", "code_challenge_method")
        tries = [("without code_challenge", flow.request(drop=names))]
        if judged:
            tries.append(("with code_challenge_method=plain", flow.request(code_challenge_method="plain")))
        hits = []
        for label, req in tries:
            how = accepted(req)
            # A code is proof by itself; a login page only when the server judges PKCE before showing it.
            if how and (judged or how == "code") and accepted(req) == how:
                hits.append((label, req, how))
        if not hits:
            return
        source, doc, _ = metadata(ctx, flow.url.split("?")[0])
        methods = [str(m)[:20] for m in doc.get("code_challenge_methods_supported") or [] if isinstance(m, str)][:5] \
            if isinstance(doc.get("code_challenge_methods_supported"), list) else []
        redirect = parse_location(flow.url, flow.uri)
        public = not redirect.is_http or redirect.host in ("localhost", "127.0.0.1", "::1")
        yield self.finding(
            url=flow.url.split("?")[0], param="code_challenge", point_kind="query", request=hits[0][1],
            severity="medium" if public else "low", confidence="firm", steps=[control, *(h[1] for h in hits[1:])],
            evidence=f"Client {flow.params['client_id'][:80]!r} starts its login with S256, but the server gives the normal answer "
                     f"{' and '.join(h[0] for h in hits)} too (twice each)."
                     + (" An unknown challenge method is refused, so PKCE is judged at this step." if judged
                        else " It issued a code.")
                     + (f" {source} advertises {', '.join(methods)}." if methods else ""),
            description=("The redirect URI belongs to an app on the user's device, which cannot keep a secret, so PKCE is its only "
                         "protection against a stolen code. " if public else
                         "For a client with a secret this only removes a second line of defence. ")
                        + "No code was exchanged: check with your own account whether the token endpoint accepts such a code.",
            detail={"accepted": [h[0] for h in hits], "advertised_methods": methods, "public_client": public})
