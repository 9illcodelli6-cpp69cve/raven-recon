"""Answers that give away what they should not: secrets, private data as a script, the token of a password reset.

All three read the normal answer, which the scan has anyway, and send nothing more unless it holds something:

``exposure.secret``        a key, a private key or a connection string with its password, in an answer or in the source map a script
                           names (1 request for that). Asked again with your session, without one, and next to it at an address
                           that does not exist: 3 requests. Documentation is full of example keys, so text written for people
                           (a page's visible text, a sentence) never counts, only values of settings: JSON, scripts, plain files.
``jsonp.private_data``     personal data inside a script. A page of any other site may load a script with the visitor's cookies and
                           read what it hands over. Needs a session that is only a cookie; 4 requests.
``reset.token_in_answer``  the answer to "I forgot my password" holds the token or the link that belongs in the mail. Whoever knows
                           an address could then set its password. Runs only where changing requests are allowed, because it asks for
                           one more mail to the address your request already names; 1 request.

Evidence holds names, never values: the values are masked and their fingerprint is kept.
"""
from __future__ import annotations

import json
import re
import secrets
from dataclasses import replace
from itertools import islice
from typing import Iterator
from urllib.parse import urljoin, urlsplit

from ...analyzers.jsonp_callback import CALLBACK_PARAMS, _wrapper_name
from ...analyzers.secrets import RULES, scan_secrets
from ...analyzers.sourcemap import find_sourcemap_reference
from ..http import Req, Resp, is_credential
from ..model import Check, CheckInfo, _json_paths, insertion_points
from ..registry import register

MAX_TEXT = 1_000_000
MAX_MAPS = 5                    # source maps read per origin
_SURE = {r.id for r in RULES if r.severity == "high"}
_SCRIPT = re.compile(r"<script\b[^>]*>(.*?)</script", re.I | re.S)
_TAG = re.compile(r"<[a-z/!]", re.I)
_WORD = re.compile(r"(?<![\w./:=-])[A-Za-z][a-z]{1,20}(?=[ ,.;:!?]|$)")
PROSE = 7                       # this many ordinary words around a value: a sentence, not a setting


def _nowhere(url: str) -> str:
    """An address beside ``url`` that nobody has."""
    u = urlsplit(url)
    return f"{u.scheme}://{u.netloc}{u.path.rstrip('/').rpartition('/')[0]}/rv{secrets.token_hex(6)}"


def _stranger(req: Req) -> Req:
    """``req`` without the session it was captured with. To be sent with ``identity=False``."""
    return req.with_(headers=tuple(h for h in req.headers if not is_credential(h[0])))


# ── secrets ──────────────────────────────────────────────────────────────────

def _around(text: str, at: int) -> str:
    """The string, or else the line, that holds position ``at``."""
    start, end = text.rfind("\n", 0, at) + 1, text.find("\n", at)
    line = text[start:end if end >= 0 else len(text)]
    at -= start
    if len(line) > 400:                             # minified: the next quotes around it
        left = max(line.rfind(q, max(0, at - 2000), at) for q in "\"'`")
        right = min((i for q in "\"'`" if (i := line.find(q, at, at + 2000)) >= 0), default=len(line))
        line = line[max(left, 0):right]
    return line[:4000]


def _in_prose(text: str, signal) -> bool:
    line, _, column = signal.location.partition(":")
    at = 0
    for _ in range(int(line) - 1):
        at = text.index("\n", at) + 1
    around = _around(text, at + int(column) - 1)
    return len(_WORD.findall(around)) >= PROSE or bool(_TAG.search(around))


def settings_in(resp: Resp) -> list:
    """The parts of an answer that hold values for programs: all of it, or the scripts of a page."""
    body = resp.body[:MAX_TEXT]
    if resp.is_html or body.lstrip()[:15].lower().startswith(("<!doctype html", "<html")):
        return _SCRIPT.findall(body)
    if resp.is_json:
        try:
            return [json.dumps(json.loads(body), indent=0, ensure_ascii=False)]         # one value per line
        except (ValueError, RecursionError):
            pass
    return [body]


def found_in(texts: list, rules=_SURE) -> dict:
    """``{(rule, fingerprint): signal}`` of the secrets in ``texts`` that are values of settings."""
    return {(s.detail["rule"], s.detail["fingerprint"]): s for text in texts for s in scan_secrets(text)
            if s.detail["rule"] in rules and not _in_prose(text, s)}


@register
class SecretInAnswer(Check):
    info = CheckInfo(
        id="exposure.secret", title="Secret in an answer", scope="request", severity="high", cwe="CWE-200", tags=("exposure", "secrets"),
        model="gitleaks, nuclei exposures", remediation="Replace the secret now, then take the route or the value out of the answer. "
        "Do not publish source maps of code that was never meant for the browser.",
        references=("https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",))

    def run_request(self, ctx, req, baseline):
        if req.method != "GET" or not 200 <= baseline.status < 300:
            return
        yield from self._ask(ctx, req, settings_in(baseline), settings_in, _SURE)
        map_url = self._map_of(ctx, req, baseline)
        if map_url:
            from ..tools.jsrecon import map_sources
            sources = lambda resp: [text for _, text in map_sources(resp.body)[0]] if resp.ok and resp.status == 200 else []  # noqa: E731
            there = Req(map_url)
            # Names say more in the original code than in a minified bundle.
            yield from self._ask(ctx, there, sources(ctx.send(there)), sources, {*_SURE, "server-side-key"}, " in the original code of a script")

    @staticmethod
    def _map_of(ctx, req, baseline) -> str:
        from .redirect import claim
        if "javascript" not in baseline.content_type and not urlsplit(req.url).path.endswith((".js", ".mjs")):
            return ""
        ref = find_sourcemap_reference(baseline.body, script_url=req.url)
        url = urljoin(req.url, ref.url) if ref and not ref.inline and ref.url else ""
        u = urlsplit(url)
        return next(iter(claim(ctx, "maps", f"{u.scheme}://{u.netloc}", [url], MAX_MAPS)), "") if url and ctx.client.allows(url) else ""

    def _ask(self, ctx, req, texts, read, rules, where=" in an answer") -> Iterator:
        seen = found_in(texts, rules)
        if not seen:
            return
        again, anonymous, missing = ctx.send(req), ctx.send(_stranger(req), identity=False), ctx.send(Req(_nowhere(req.url)))
        mine, open_, everywhere = (found_in(read(r), rules) if r.ok else {} for r in (again, anonymous, missing))
        for key, s in seen.items():
            if key not in mine:
                continue                            # another value each time: a token made for this visit
            public, every = key in open_, key in everywhere
            by_name = s.detail["rule"] == "server-side-key"
            kept = replace(anonymous if public else again, body="")
            yield self.finding(
                url=req.url, request=req, response=kept, title=s.title.removesuffix(" observed") + where,
                severity="medium" if by_name or not public else "high", confidence="firm" if by_name or every else "confirmed",
                evidence=f"{s.evidence} (masked). Asked again without a session: HTTP {anonymous.status}"
                         + (", the same secret" if public else ", not shown; with your session it is") + ". An address that does not exist: "
                         + ("the same secret, so every page shows it" if every else "not shown") + "."
                         + (" That it is a secret is judged by its name." if by_name else ""),
                detail={"rule": s.kind, "fingerprint": key[1], "not_tested": ["whether the secret still works: it was not used"]})


# ── private data as a script ─────────────────────────────────────────────────

_MAIL = re.compile(r"[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,4}")
_PRIVATE = re.compile(r"e-?mail|phone|mobile|address|street|iban|birth|salary|balance|token|secret|session|csrf|first_?name|last_?name|full_?name|ssn", re.I)
_OBJECT = re.compile(r"[(=]\s*(?=[{\[])")


def _values(resp: Resp) -> dict:
    """``{name: value}`` of the private-looking fields in the object that a script carries."""
    body, out = resp.body[:MAX_TEXT], {}
    for m in islice(_OBJECT.finditer(body), 10):
        try:
            rows = list(_json_paths(json.JSONDecoder().raw_decode(body, m.end())[0]))
        except (ValueError, RecursionError):
            continue
        names = {".".join(map(str, path)): str(v) for path, v in rows if v not in (None, "", True, False, 0)}
        out |= {k: v for k, v in names.items() if _PRIVATE.search(k) or _MAIL.fullmatch(v)}
    return out


@register
class PrivateScript(Check):
    info = CheckInfo(
        id="jsonp.private_data", title="Private data is served as a script that any site can load", scope="request", severity="medium",
        cwe="CWE-352", tags=("exposure", "client", "jsonp"), model="Burp Scanner (JSONP, cross-domain script include)",
        remediation="Serve the data as application/json with X-Content-Type-Options: nosniff and drop the callback. If a script is needed, "
                    "ask for a custom header or token, and set the session cookie to SameSite=Lax or Strict.",
        references=("https://portswigger.net/kb/issues/00500200_cross-domain-script-include",
                    "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html"))

    def run_request(self, ctx, req, baseline):
        script = re.search(r"javascript|ecmascript", baseline.content_type) or not baseline.is_json and not baseline.is_html and _wrapper_name(baseline.body)
        if req.method != "GET" or baseline.status != 200 or not script or not _values(baseline):
            return
        sent = [(k.lower(), v) for k, v in (*(ctx.client.headers if ctx.client.sends_credentials(req.url) else ()), *req.headers)]
        if {k for k, v in sent if is_credential(k)} != {"cookie"}:
            return                                  # another site cannot make a browser send a header
        foreign = req.with_header("Referer", "https://site.invalid/").with_header("Sec-Fetch-Site", "cross-site").with_header(
            "Sec-Fetch-Dest", "script").with_header("Sec-Fetch-Mode", "no-cors")
        mine = ctx.send(foreign)
        anonymous = ctx.send(_stranger(foreign), identity=False)
        got, open_ = _values(mine), _values(anonymous) if anonymous.ok else {}
        private = sorted(k for k, v in got.items() if open_.get(k) != v and _values(baseline).get(k) == v)      # a fresh nonce is not stable
        if mine.status != 200 or not private or not anonymous.ok or re.search(r"javascript", mine.content_type) is None and \
                "nosniff" in mine.header("x-content-type-options").lower():
            return
        point = next((p for p in insertion_points(req) if p.kind == "query" and p.name.lower() in CALLBACK_PARAMS), None)
        name, chosen = "rv" + secrets.token_hex(4), ""
        if point and _wrapper_name(ctx.send(foreign.with_(url=point.build(name).url)).body) == name:
            chosen = f" The name of the function is the caller's choice ({point.name}={name} was taken)."
        elif not (_wrapper_name(mine.body) or re.match(r"\s*(?:var|let|window\.|self\.|[\w$.]+\s*=)", mine.body)):
            return                                  # a bare object is no statement: the browser hands nothing over
        again = sorted(k for k, v in _values(ctx.send(foreign)).items() if got.get(k) == v)
        confirmed = set(private) <= set(again)
        yield self.finding(
            url=req.url, request=foreign, response=replace(mine, body=""), confidence="confirmed" if confirmed else "firm",
            evidence=f"Asked for as a script of another site, with your cookie, the answer ({mine.content_type}) holds {', '.join(private[:8])}; "
                     f"without the cookie these are missing (HTTP {anonymous.status}).{chosen}",
            description="A page on any other site can include this address as a script and read the data of a visitor who is signed in here.",
            detail={"fields": private[:30], "callback": point.name if chosen else "",
                    "not_tested": ["whether the browser sends the session cookie there: with SameSite=Lax or Strict it does not. "
                                   "Look at its Set-Cookie line"]})


# ── the reset token ──────────────────────────────────────────────────────────

_RESET_PATH = re.compile(r"forgot|reset|recover|lost-?pass|password[-_/]?(?:mail|link|request)", re.I)
_RESET_NAME = re.compile(r"(?:reset|recovery|recover|forgot|password)[-_]?(?:password[-_]?)?(?:token|code|key|link|url|hash|pin|otp)$", re.I)
_LINK = re.compile(r"https?://[^\s\"'<>\\]{1,300}?(?:reset|recover|forgot|password)[^\s\"'<>\\]{0,200}?[?&/](?:token|code|key|t)[=/]([\w.~%-]{8,200})", re.I)


def reset_tokens(resp: Resp, req: Req) -> dict:
    """``{where: value}`` of what opens a reset, when the request did not bring it."""
    out = {}
    if resp.is_json:
        try:
            for path, value in _json_paths(json.loads(resp.body[:MAX_TEXT])):
                name = str(path[-1]) if path else ""
                if _RESET_NAME.search(name) and isinstance(value, (str, int)) and not isinstance(value, bool) and len(str(value)) >= 4:
                    out[name] = str(value)
        except (ValueError, RecursionError):
            pass
    out |= {"a link": m[1] for m in _LINK.finditer(resp.body[:MAX_TEXT])} if not out else {}
    return {k: v for k, v in out.items() if v not in req.body and v not in req.url}


@register
class ResetToken(Check):
    info = CheckInfo(
        id="reset.token_in_answer", title="Password reset token in the answer", scope="request", severity="high", risk="state_changing",
        cwe="CWE-640", tags=("auth", "exposure"), model="OWASP WSTG (weak password change or reset)",
        remediation="Send the token only to the address of the account, and answer the same whether the account exists or not.",
        references=("https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html",))

    def run_request(self, ctx, req, baseline):
        if not req.state_changing or not _RESET_PATH.search(urlsplit(req.url).path) or not 200 <= baseline.status < 300:
            return
        seen = reset_tokens(baseline, req)
        if not seen:
            return
        bare = _stranger(req)
        resp = ctx.send(bare, identity=False)
        again = reset_tokens(resp, req) if resp.ok else {}
        names = sorted(seen.keys() & again.keys())
        if not names:
            return                                  # only for somebody who is signed in: a page that changes the own password
        fresh = any(seen[n] != again[n] for n in names)
        yield self.finding(
            url=req.url, request=bare, response=replace(resp, body=""), confidence="firm",
            evidence=f"The answer to a request for a password reset, sent without a session, holds {', '.join(names)} "
                     f"({', '.join(f'{len(again[n])} characters' for n in names)}, {'a new value each time' if fresh else 'the same value again'}; not kept).",
            description="If this is what the mail carries, whoever knows an address can set a new password for its account.",
            detail={"fields": names, "not_tested": ["whether the value alone sets a new password: try it by hand with your own account"]})
