"""What does a file upload really validate? Replays your own captured upload with harmless variants.

``--request`` is the upload you captured yourself: a raw HTTP request, a curl command with the body, or
any file the scanner imports. It writes files to the target, so it needs ``state_changing``. Use your
own account, and delete the files afterwards: the result lists every name that was sent.
Models: Upload Scanner for Burp and fuxploider, without their payloads.

What is sent
------------
Files of a few bytes: a random marker as plain text, an inert HTML or SVG element with a random id, or
a 1x1 GIF. There is never a script, server code or a polyglot. A ``.php`` file holds one line of text.

What is concluded
-----------------
* The first upload is the control: your file under a new name. If it fails, nothing else is sent.
* Names and contents carry different random tokens, so a page that merely echoes the *name* is never
  taken for the stored file. Only a file that was fetched again and holds its content token is evidence.
* ``upload.active_content``: HTML or SVG comes back unchanged, inline, with a type a browser renders as
  a document, from an in-scope origin. ``medium`` on the origin you uploaded to, ``low`` on another one.
* ``upload.dangerous_extension``: a file with a server script extension is stored and served under it.
  Whether the server would *execute* it was not tested.
* ``upload.path_traversal``: a file named ``../name`` was stored one directory higher.
* The rest (extension list, type and content checks) is a summary for your own follow-up.

``--retrieve`` tells where stored files are: a URL with ``{name}`` (file name) or ``{stem}`` (without
extension), or a regular expression whose first group is the link in the upload's answer. Without it the
answer and its Location header are searched. Files on out-of-scope hosts are not fetched.

Requests: at most ``max_uploads`` uploads (default 12), each with up to 2 fetches, and 1 or 2 per finding.
Limits: bodies are text here, so a binary picture is replaced by a small GIF. One-time CSRF tokens make the
control fail. A server that re-encodes images or renames files without telling where stays unknown.
"""
from __future__ import annotations

import json
import re
import secrets
from dataclasses import dataclass, replace
from typing import Optional
from urllib.parse import quote, unquote, urljoin, urlsplit

from ...analysis import clean
from ...reqlab.multipart_builder import build, parse
from ...scope import canonical_url
from ..compare import normalise
from ..http import CREDENTIAL_HEADERS, Req, Resp
from ..model import Finding
from ..session import Param, ToolResult
from .race import parse_requests

NAME = "upload"
HELP = "which file names, types and contents an upload accepts and how it serves them (writes files)"
PARAMS = (
    Param("request", "your captured multipart upload: raw HTTP, curl or an importable file", kind="text", required=True, file=True),
    Param("retrieve", "where stored files are: URL with {name} or {stem}, or a regex for the link in the answer"),
    Param("max_uploads", "most files to upload (1 to 30)", kind="int", default=12),
)
# 1x1 pixel, no colour table. Every byte is ASCII, so it survives a text body unchanged.
GIF = "GIF89a\x01\x00\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"
SCRIPT_EXT = re.compile(r"\.(?:php|jsp|aspx)[. ]*$", re.I)
ACTIVE_TYPES = {"html": ("text/html", "application/xhtml+xml"),
                "svg": ("image/svg+xml", "text/html", "application/xhtml+xml", "text/xml", "application/xml")}
MAX_TEXT = 200_000


@dataclass
class Variant:
    """One file to upload. ``token`` is in the content only, ``name`` holds another one."""

    label: str
    name: str
    ctype: str
    content: str
    token: str = ""
    markup: str = ""                # html | svg: ``content`` must come back verbatim to count
    request: Optional[Req] = None
    response: Optional[Resp] = None
    stored_url: str = ""
    stored: Optional[Resp] = None   # the fetched file, once it proved to hold the token
    fetched_by: Optional[Req] = None
    outside: str = ""               # stored on a host outside the scope
    accepted: Optional[bool] = None

    @property
    def stem(self) -> str:
        return re.search(r"rvn[0-9a-f]{8}", self.name)[0]

    def to_dict(self) -> dict:
        return {"label": self.label, "filename": self.name[:120], "content_type": self.ctype,
                "status": self.response.status if self.response else 0, "accepted": self.accepted,
                "stored_url": self.stored_url or self.outside, "served_as": self.stored.header("content-type") if self.stored else "",
                "disposition": clean(self.stored.header("content-disposition"), 120) if self.stored else "",
                "nosniff": "nosniff" in self.stored.header("x-content-type-options").lower() if self.stored else None}


def make(label: str, name: str, ctype: str, kind: str = "text") -> Variant:
    """``name`` uses ``@`` for the random stem. ``kind``: text, html, svg, gif."""
    token = "q" + secrets.token_hex(8)
    content = {"text": f"raven upload test {token}", "gif": GIF + token,
               "html": f'<!doctype html><title>upload test</title><p id="{token}">raven upload test</p>',
               "svg": f'<svg xmlns="http://www.w3.org/2000/svg" width="9" height="9"><desc id="{token}">raven upload test</desc></svg>'}[kind]
    return Variant(label, name.replace("@", "rvn" + secrets.token_hex(4)), ctype, content, token,
                   kind if kind in ("html", "svg") else "")


def active(resp: Resp, v: Variant) -> str:
    """Why a browser would render this stored file as a document, or ``""``."""
    if v.token not in resp.body or v.content not in resp.body or resp.status != 200:
        return ""                           # changed or escaped on the way
    if "attachment" in resp.header("content-disposition").lower():
        return ""
    policy = resp.header("content-security-policy").lower()
    if "sandbox" in policy and "allow-scripts" not in policy or re.search(r"(?:default|script)-src\s+'none'", policy):
        return ""
    kind = resp.content_type
    if kind in ACTIVE_TYPES[v.markup]:
        return f"Content-Type {kind}"
    if not kind and v.markup == "html" and "nosniff" not in resp.header("x-content-type-options").lower():
        return "no Content-Type and no nosniff, so browsers detect HTML"
    return ""


class Uploader:
    """Sends variants, finds the stored copies and keeps the list of everything that was sent."""

    def __init__(self, session, req: Req, retrieve: str, limit: int):
        parsed = parse(req.body, content_type=req.header("content-type"))
        self.parts = list(parsed.parts)
        self.index = next((i for i, p in enumerate(self.parts) if p.filename is not None), -1)
        if self.index < 0:
            raise ValueError("the request has no multipart part with a file name")
        self.session, self.req, self.limit, self.sent = session, req, limit, []
        self.untried: list = []
        self.control: Optional[Variant] = None
        self.template = retrieve if "{name}" in retrieve or "{stem}" in retrieve else ""
        try:
            self.pattern = re.compile(retrieve) if retrieve and not self.template else None
        except re.error as exc:
            raise ValueError(f"retrieve is neither a URL with {{name}} nor a regular expression: {exc}") from None

    @property
    def original(self):
        return self.parts[self.index]

    def _request(self, v: Variant) -> Req:
        parts = list(self.parts)
        parts[self.index] = replace(self.original, filename=v.name, content_type=v.ctype, value=v.content)
        built = build(parts)
        return self.req.with_header("Content-Type", built.content_type).with_(body=built.body)

    def send(self, v: Variant) -> Optional[Variant]:
        """Upload, then look for the stored file. None when ``max_uploads`` is used up."""
        if len(self.sent) >= self.limit:
            self.untried.append(v.label)
            return None
        v.request = self._request(v)
        self.sent.append(v)                 # listed before it leaves: a stopped run must name it too
        v.response = resp = self.session.send(v.request)
        if not resp.ok:
            return v
        for url in self.candidates(v):
            if self.fetch(v, url):
                break
        if v.stored:
            v.accepted = True
        elif resp.status >= 400:
            v.accepted = False
        elif self.control is not None:
            # The same answer as the accepted control: probably stored, but that is not evidence.
            v.accepted = True if self._shape(v) == self._shape(self.control) else None
        return v

    @staticmethod
    def _shape(v: Variant) -> str:
        text = normalise(v.response.header("location") + "\n" + v.response.body, (v.name, v.stem, v.ctype))
        return f"{v.response.status} " + re.sub(r"\.\w{1,8}\b|\d+", "#", text)

    def candidates(self, v: Variant) -> list:
        """At most two places where the file may be, best first."""
        if self.template:
            found = [self.template.replace("{name}", quote(v.name, safe="")).replace("{stem}", v.stem)]
        else:
            text = (v.response.header("location") + "\n" + v.response.body[:MAX_TEXT]).replace("\\/", "/")
            if self.pattern:
                found = [m[1] if m.re.groups else m[0] for m in list(self.pattern.finditer(text))[:2]]
            else:
                ext = v.name.rstrip(". ").rpartition(".")[2].lower()
                links = [m[0].rstrip(".,;)") for m in re.finditer(r"(?:https?://|(?<![\w<.:/-])/(?!/))[^\s\"'<>\\]{1,500}", text)]
                links += re.findall(r'"([^"\s<>]{0,300}' + v.stem + r'[^"\s<>]{0,300})"', text)
                found = sorted((ln for ln in dict.fromkeys(links) if v.stem in ln or urlsplit(ln).path.lower().endswith("." + ext)),
                               key=lambda ln: v.stem not in ln)
        out = []
        for link in found:
            if not link:
                continue
            # "uploads/x.png" in JSON is relative to the site, not to the upload endpoint
            base = self.req.url if "://" in link or link[0] in "/." else urljoin(self.req.url, "/")
            try:
                out.append(canonical_url(urljoin(base, link).split("#")[0]))
            except (ValueError, UnicodeError):
                continue
        return list(dict.fromkeys(out))[:2]

    def _get(self, url: str) -> Req:
        """Cookies of the captured request go along only to the origin it was made for."""
        same = self.same_origin(url)
        return Req(url, headers=[(k, v) for k, v in self.req.headers if same and k.lower() in CREDENTIAL_HEADERS])

    def same_origin(self, url: str) -> bool:
        return urlsplit(url)[:2] == urlsplit(canonical_url(self.req.url))[:2]

    def fetch(self, v: Variant, url: str) -> bool:
        if not self.session.client.allows(url):
            v.outside = v.outside or url
            return False
        req = self._get(url)
        resp = self.session.send(req, identity=self.same_origin(url))
        if resp.ok and resp.status == 200 and v.token in resp.body:
            v.stored_url, v.stored, v.fetched_by = url, resp, req
            return True
        return False

    def again(self, v: Variant) -> Optional[Resp]:
        """The repeat behind every finding."""
        resp = self.session.send(v.fetched_by, identity=self.same_origin(v.stored_url))
        return resp if resp.ok and v.token in resp.body else None

    # ── the plan ─────────────────────────────────────────────────────────────

    def start(self) -> bool:
        """Control upload. A text file is replayed in kind, anything binary becomes a GIF."""
        part = self.original
        ext = re.search(r"\.[A-Za-z0-9]{1,8}$", part.filename or "")
        ext = ext[0] if ext else ""
        if part.value.isascii() and not part.value.startswith("GIF8") and "\0" not in part.value:
            tries = [make("control", "@" + ext, part.content_type, "text")]
            if len(part.value.strip()) >= 16:       # your own content, when it is long enough to recognise
                tries[0].content, tries[0].token = part.value, part.value.strip()[:200]
        else:
            tries = [make("control", "@" + ext, part.content_type, "gif")]
            if part.content_type != "image/gif":
                tries.append(make("control (GIF)", "@.gif", "image/gif", "gif"))
        for v in tries:
            if self.send(v) and v.response.ok and v.response.status < 400:
                self.control, v.accepted = v, True
                return True
        return False

    def run(self) -> None:
        if not self.start():
            return
        ext, ctype = self.control.name.partition(".")[2], self.control.ctype
        ext, kind = "." + ext if ext else "", "gif" if self.control.content.startswith("GIF8") else "text"
        self.send(make("unknown extension", "@.rvnfile", "application/octet-stream"))
        html = self.send(make("HTML file", "@.html", "text/html", "html"))
        self.send(make("SVG file", "@.svg", "image/svg+xml", "svg"))
        php = self.send(make(".php with plain text", "@.php", "text/plain"))
        self.send(make("HTML content under the original name and type", "@" + ext, ctype, "html"))
        self.traversal(make("../ in the name", "../@" + ext, ctype, kind))
        if html and not html.accepted:
            self.send(make("HTML file, original content type", "@.html", ctype, "html"))
        if php and php.accepted:
            self.send(make(".jsp with plain text", "@.jsp", "text/plain"))
            self.send(make(".aspx with plain text", "@.aspx", "text/plain"))
        else:
            for label, name in ((".php, original content type", "@.php"), ("mixed case extension", "@.PhP"),
                                ("trailing dot", "@.php."), ("encoded NUL before the extension", "@.php%00" + ext),
                                ("double extension", "@.php" + ext), ("trailing space", "@.php ")):
                self.send(make(label, name, ctype, kind))
        self.send(make("Unicode name", "@-\u00e9\u6f22" + ext, ctype, kind))
        self.send(make("300 character name", "@" + "a" * 290 + ext, ctype, kind))

    def traversal(self, v: Variant) -> None:
        """Was ``../x`` stored next to the upload directory? Needs a control that kept its name."""
        self.send(v)
        home = self.control.stored_url
        if v.response is None or not v.response.ok or v.stored or self.control.stem not in home:
            return
        here = urljoin(home, v.name.rpartition("/")[2])
        for url in (urljoin(here, v.name), here):
            if self.fetch(v, url):
                v.accepted = True
                return


# ── results ──────────────────────────────────────────────────────────────────

def _finding(up: Uploader, v: Variant, check_id: str, title: str, severity: str, confidence: str, evidence: str, **kw) -> Finding:
    return Finding(check_id=check_id, title=title, severity=severity, confidence=confidence, url=up.req.url, method=up.req.method,
                   param=up.original.name, point="multipart", request=v.request, response=v.stored, steps=[v.fetched_by],
                   evidence=evidence, **kw)


def active_content(up: Uploader) -> list:
    hits = [(v, why) for v in up.sent if v.markup and v.stored and (why := active(v.stored, v))]
    hits.sort(key=lambda h: not up.same_origin(h[0].stored_url))
    for v, why in hits:
        repeat = up.again(v)
        if repeat is None or not active(repeat, v):
            continue
        home = up.same_origin(v.stored_url)
        return [_finding(
            up, v, "upload.active_content", f"Uploaded {v.markup.upper()} is served as a document "
            + ("from the application's own origin" if home else "from another in-scope origin"),
            "medium" if home else "low", "confirmed",
            f"{v.name} ({v.ctype}) came back unchanged from {v.stored_url} with {why}, inline, in two requests.", cwe="CWE-434",
            description="Anyone who opens the link gets a document written by the uploader. If scripts survive too, this is stored XSS"
                        + (" in the application's origin" if home else ", limited to the origin that serves the files")
                        + ". The test file had no script: a filter that only removes scripts would not show here.",
            remediation="Serve user files from a separate domain with Content-Disposition: attachment and X-Content-Type-Options: "
                        "nosniff, allow only the types you need, and re-encode images.",
            references=("https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html",
                        "https://portswigger.net/web-security/file-upload"),
            detail={"variants": [h[0].label for h in hits], "stored_url": v.stored_url, "same_origin": home})]
    return []


def dangerous_extension(up: Uploader) -> list:
    # The whole body must be the file: a page that shows its text is not the stored file.
    hits = [v for v in up.sent if v.stored and v.stored.body.strip() == v.content.strip()
            and SCRIPT_EXT.search(unquote(urlsplit(v.stored_url).path))]
    hits.sort(key=lambda v: v.stored.content_type != "text/html")
    for v in hits[:1]:
        repeat = up.again(v)
        if repeat is None:
            continue
        handled = repeat.content_type == "text/html"
        return [_finding(
            up, v, "upload.dangerous_extension", "Upload stores files with a server script extension", "medium" if handled else "low",
            "firm" if handled else "tentative",
            f"{v.name} was stored and is served from {v.stored_url} as {repeat.content_type or 'no content type'}. "
            "It holds plain text without code, so execution was not tested.", cwe="CWE-434",
            description="The extension is not filtered. Whether the server runs such files is unknown: "
                        + ("text/html is the type a script handler sends by default, which makes it more likely. " if handled else
                           "the content type suggests a plain file download. ")
                        + "Ask the program before you test execution.",
            remediation="Allow only the extensions you need, store files under generated names outside the web root, and disable "
                        "script handlers in the upload directory.",
            references=("https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html",
                        "https://cwe.mitre.org/data/definitions/434.html"),
            detail={"variants": [h.label for h in hits], "stored_url": v.stored_url, "execution_tested": False})]
    return []


def _body(up: Uploader, url: str) -> str:
    return up.session.send(up._get(url), identity=up.same_origin(url)).body


def path_traversal(up: Uploader) -> list:
    for v in up.sent:
        if not v.name.startswith("../") or not v.stored or not up.control.stored_url:
            continue
        home = urljoin(up.control.stored_url, ".")
        if urljoin(v.stored_url, ".") != urljoin(home, "..") or home == urljoin(home, "..") or up.again(v) is None:
            continue
        higher = urljoin(home, "../" + up.control.name)     # a server that ignores the directory would fool this test
        if up.control.token in _body(up, higher):
            continue
        return [_finding(
            up, v, "upload.path_traversal", "The file name of an upload can leave the upload directory", "high", "confirmed",
            f"A file named {v.name} is served from {v.stored_url}, one directory above {home}, where the control "
            f"{up.control.name} was stored.", cwe="CWE-22",
            description="The name is joined to the upload path without removing directory parts. An uploader can place files in "
                        "other directories and may overwrite existing ones. Only one new, uniquely named file was written.",
            remediation="Ignore the client's file name or keep only its last component, then check that the final path is inside the "
                        "upload directory.",
            references=("https://owasp.org/www-community/attacks/Path_Traversal", "https://cwe.mitre.org/data/definitions/22.html"),
            detail={"stored_url": v.stored_url, "upload_directory": home})]
    return []


def _summary(up: Uploader) -> list:
    if not up.control:
        last = up.sent[-1].response if up.sent else None
        return ["the control upload was not accepted (" + (f"status {last.status}" if last and last.status else last.error if last else "not sent")
                + "), so nothing else was sent. Capture a fresh upload: one-time tokens, an expired session or a strict image check "
                "(binary files are replaced by a small GIF) are the usual reasons"]
    by = {v.label: v for v in up.sent}
    word = {True: "accepted", False: "refused", None: "unclear"}
    lines = [f"{v.label}: {word[v.accepted]} [{v.response.status if v.response else 0}]"
             + (f", stored at {v.stored_url} as {v.stored.header('content-type') or 'no content type'}" if v.stored else
                f", stored outside the scope ({urlsplit(v.outside).hostname}), not fetched" if v.outside else "") for v in up.sent]
    if (v := by.get("unknown extension")) and v.accepted:
        lines.append("no allow-list of extensions: a made-up extension was accepted")
    if (v := by.get("HTML content under the original name and type")) and v.accepted:
        lines.append("the content is not compared with the declared type and extension")
    if not any(v.stored for v in up.sent):
        lines.append("no stored file was found, so nothing can be reported: tell where files are served with --retrieve")
    return lines


def run(session, params) -> ToolResult:
    if not 1 <= params["max_uploads"] <= 30:
        raise ValueError("max_uploads must be 1 to 30")
    if not session.allows_risk("state_changing"):
        text = "nothing sent: this uploads files, allow state_changing (--allow state-changing) and use your own account"
        return ToolResult(data={"ran": False, "reason": text}, lines=[text])
    reqs = [r for r in parse_requests(params["request"]) if r.content_type == "multipart/form-data"]
    if not reqs:
        raise ValueError("no multipart/form-data request in the file (curl -F names a local file only: capture the raw request)")
    if not session.client.allows(reqs[0].url):
        text = f"nothing sent: outside the engagement scope: {reqs[0].url}"[:300]
        return ToolResult(data={"ran": False, "reason": text}, lines=[text])
    up, found = Uploader(session, reqs[0], params["retrieve"] or "", params["max_uploads"]), []

    def result() -> ToolResult:
        lines = _summary(up)
        if up.untried:
            lines.append("not tried (max_uploads): " + ", ".join(up.untried))
        left = [v for v in up.sent if v.accepted is not False]
        if left:
            lines.append("delete these files, they may be stored: " + ", ".join(json.dumps(v.name[:60]) for v in left))
        return ToolResult(data={"ran": True, "uploaded": [v.to_dict() for v in up.sent], "not_tried": up.untried}, lines=lines,
                          findings=found, urls=[v.stored_url for v in up.sent if v.stored])
    session.partial = result
    up.run()
    for check in (path_traversal, active_content, dangerous_extension):
        found += check(up)
    return result()
