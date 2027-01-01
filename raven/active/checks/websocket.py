"""Cross-site WebSocket hijacking: cookie-authenticated handshakes accepted from any origin.

Browsers attach cookies to a WebSocket handshake started by any web site and do not apply the
same-origin policy to it, so the server has to check ``Origin`` itself. Endpoints come from the
request being scanned (it answers 101 or 426, or asks for an upgrade), from ``ws://`` / ``wss://``
URLs and ``new WebSocket(...)`` calls in HTML and JavaScript, and from up to ``MAX_SCRIPTS``
same-origin scripts of the page. Only endpoints on the same host are tried.

Handshakes carry what a victim's browser would send: the operator's cookies and ``Origin``, never
``Authorization`` or other credential headers. The connection is closed right after the answer;
no frame is sent and frames that arrive are not read.

Proof, per endpoint: accepted with the site's own origin (control), accepted twice with foreign
origins on a reserved domain, refused twice without cookies. An endpoint that also accepts a
handshake without cookies is not reported: it may be public or authenticate in its first message.
An endpoint whose URL carries a token or signature is skipped, since another site cannot know it.

Cost: at most 7 handshakes per endpoint, 4 endpoints per page, each endpoint and script once per
scan, plus at most 3 script downloads per page.
"""
from __future__ import annotations

import re
import secrets
import threading
from urllib.parse import parse_qsl, urljoin, urlsplit
from weakref import WeakKeyDictionary

from ..http import CREDENTIAL_HEADERS, Req
from ..model import Check, CheckInfo
from ..registry import register

MAX_TEXT = 1_000_000
MAX_SCRIPTS = 3
MAX_ENDPOINTS = 4
_LOCATION = r"(?:(?:window|document|self)\.)?location\.host(?:name)?"
_ABSOLUTE = re.compile(r"(?i)\bwss?://[^\s\"'`<>\\)]{3,300}")
_JOINED = re.compile(r"(?i)://[\"'`]\s{0,5}\+\s{0,5}" + _LOCATION + r"\s{0,5}\+\s{0,5}[\"'`](/[^\s\"'`<>\\]{0,200})[\"'`]")
_CALL = re.compile(r"\bnew\s{1,5}WebSocket\(\s{0,20}[\"'`](/[^\s\"'`<>\\]{0,200})[\"'`]")
_TEMPLATE_HOST = re.compile(r"\$\{\s{0,5}" + _LOCATION + r"\s{0,5}\}")
_SCRIPT = re.compile(r"(?i)<script\b[^>]{0,300}?\bsrc\s{0,3}=\s{0,3}[\"']?([^\s\"'>]{1,300})")
_SECRET_NAME = re.compile(r"(?i)token|ticket|csrf|xsrf|auth|jwt|nonce|sig|key|secret|sid")
_UPGRADE_TEXT = re.compile(r"(?i)websocket|upgrade required|can \"?upgrade")


def find_endpoints(text: str, page_url: str) -> list:
    """WebSocket URLs (as http/https) on the page's own host mentioned in HTML or JavaScript."""
    page, text = urlsplit(page_url), text[:MAX_TEXT]
    found = []
    for m in _ABSOLUTE.finditer(_TEMPLATE_HOST.sub(page.netloc, text)):
        found.append(re.sub(r"(?i)^ws", "http", m.group().rstrip(".,;")))
    for pattern in (_JOINED, _CALL):
        found += [f"{page.scheme}://{page.netloc}{m.group(1)}" for m in pattern.finditer(text)]
    if "/socket.io/" in text or "socket.io.js" in text or "socket.io.min.js" in text:
        found.append(f"{page.scheme}://{page.netloc}/socket.io/?EIO=4&transport=websocket")
    out = []
    for url in dict.fromkeys(found):
        try:
            # ws:// on an https page is mixed content: browsers refuse it, and it would send the cookie in clear.
            same = urlsplit(url).hostname == page.hostname and not (page.scheme == "https" and url.startswith("http:"))
        except ValueError:
            continue
        if same and "${" not in url:
            out.append(url)
    return out


def wants_upgrade(req: Req, resp) -> bool:
    return resp.status in (101, 426) or "websocket" in resp.header("upgrade").lower() \
        or req.header("upgrade").lower() == "websocket" \
        or (resp.status == 400 and bool(_UPGRADE_TEXT.search(resp.body[:500])))


@register
class CrossOriginWebSocket(Check):
    info = CheckInfo(
        id="ws.cross_origin", title="WebSocket accepts cookie-authenticated handshakes from other origins",
        scope="request", severity="medium", risk="safe", cwe="CWE-1385", tags=("websocket", "csrf"),
        model="CSWSH testing (Burp Suite, cswsh tools)",
        remediation="Compare Origin with an exact allow-list during the handshake, or require an unguessable per-session "
                    "token in it. Set SameSite=Lax or Strict on the session cookie as a second layer.",
        references=("https://portswigger.net/web-security/websockets/cross-site-websocket-hijacking",
                    "https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html",
                    "https://www.rfc-editor.org/rfc/rfc6455#section-10.2"))

    def __init__(self):
        self._seen = WeakKeyDictionary()        # client -> URLs already handled in that scan
        self._lock = threading.Lock()

    def _first_time(self, client, url: str) -> bool:
        with self._lock:
            seen = self._seen.setdefault(client, set())
            if url in seen:
                return False
            seen.add(url)
            return True

    def run_request(self, ctx, req, baseline):
        direct = wants_upgrade(req, baseline)
        script = "javascript" in baseline.content_type
        if not (direct or script or baseline.is_html):
            return
        sent = {k.lower(): (k, v) for k, v in (*ctx.client.headers, *req.headers)}
        cookie = sent.get("cookie", ("", ""))[1]
        if not cookie:
            return                              # nothing a browser would add for the attacker
        if ctx.raw_send is None:
            ctx.log("ws.cross_origin: not available here (no raw sender)")
            return
        endpoints = [req.url] if direct else find_endpoints(baseline.body, req.url)
        if baseline.is_html and not direct:
            endpoints += self._from_scripts(ctx, req, baseline)
        others = [(k, v) for low, (k, v) in sent.items() if low not in CREDENTIAL_HEADERS
                  and not low.startswith(("content-", "sec-", "x-requested-with")) and low not in ("origin", "referer", "accept")]
        for url in list(dict.fromkeys(endpoints))[:MAX_ENDPOINTS]:
            if any(_SECRET_NAME.search(k) for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)):
                continue
            if ctx.client.allows(url) and self._first_time(ctx.client, "ws " + url):
                yield from self._test(ctx, url, others, cookie)

    def _from_scripts(self, ctx, req, baseline) -> list:
        page, out, fetched = urlsplit(req.url), [], 0
        for m in _SCRIPT.finditer(baseline.body[:MAX_TEXT]):
            try:
                url = urljoin(req.url, m.group(1)).split("#")[0]
                same = urlsplit(url)[:2] == page[:2]
            except ValueError:
                continue
            if fetched >= MAX_SCRIPTS:
                break
            if same and ctx.client.allows(url) and self._first_time(ctx.client, "js " + url):
                fetched += 1
                out += find_endpoints(ctx.send(Req(url)).body, req.url)
        return out

    def _test(self, ctx, url, others, cookie):
        u = urlsplit(url)
        own = f"{u.scheme}://{u.netloc}"

        def shake(origin, with_cookie=True):
            headers = [*others, ("Origin", origin)] + ([("Cookie", cookie)] if with_cookie else [])
            return ctx.raw_send.ws_handshake(url, headers)

        def refused(result):
            """A definite no: an answer other than 101 that is not a rate limit or an error."""
            return 300 <= result.status < 500 and result.status not in (408, 425, 429)

        def foreign(prefix=""):
            return f"https://{prefix}{secrets.token_hex(5)}.example"

        if not shake(own).upgraded:
            return
        prefix, origin = "", foreign()
        if not shake(origin).upgraded:
            prefix = u.hostname + "." if "." in u.hostname else ""
            origin = foreign(prefix)            # a check for "starts with our host name"
            if not prefix or not shake(origin).upgraded:
                return
        if not refused(shake(own, False)):
            return
        if not shake(foreign(prefix)).upgraded or not refused(anonymous := shake(own, False)):
            return
        how = "an origin that merely starts with the site's host name" if prefix else "an unrelated origin"
        shown = Req(url, headers=[("Connection", "Upgrade"), ("Upgrade", "websocket"), ("Sec-WebSocket-Version", "13"),
                                  ("Sec-WebSocket-Key", "AAAAAAAAAAAAAAAAAAAAAA=="), ("Origin", origin), ("Cookie", cookie)])
        yield self.finding(
            url=url, request=shown, confidence="confirmed",
            evidence=f"Handshake with the session cookie and Origin {origin}: 101, twice with different origins. "
                     f"Without the cookie: {anonymous.status}, twice. With the site's own origin: 101.",
            description=f"The server upgrades a cookie-authenticated connection for {how}, so a page on another site may open "
                        "it as the victim and read and send messages. Check by hand: the session cookie's SameSite value "
                        "(Lax or Strict keeps a browser from attaching it cross-site; a sibling subdomain is still same-site), and "
                        "what the messages expose.",
            detail={"endpoint": re.sub("^http", "ws", url), "foreign_origin": origin, "anonymous_status": anonymous.status})
