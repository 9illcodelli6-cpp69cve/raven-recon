"""From scripts to requests: what ``crawl`` and ``jsrecon`` share.

* ``ScriptFacts`` collects every script of a target in one ``js_calls.Program`` and turns what the code sends into
  ``Req`` objects with query, body and content type. Nothing is sent here; a write is a seed like any other and waits for
  ``state_changing``.
* ``read_whole`` continues a script, map or description that the sender cut, with ``Range`` requests, up to
  ``MAX_DOCUMENT``. What stays cut is said.
* ``manifest_scripts``, ``MANIFESTS``, ``app_roots``: build manifests that name scripts no page links.

A base URL that the code does not show for a call (``this.http.get(cfg.base + "/x")``) is never made up silently:
``guesses`` offers the bases seen elsewhere in the same scripts, and the crawler keeps such a URL only when its answer
differs from that of a random sibling.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import deque
from dataclasses import replace
from typing import Any, Iterable, Optional
from urllib.parse import quote, urljoin, urlsplit

from ..analyzers.base import MAX_INPUT_CHARS
from ..analyzers.js_calls import MAX_SCRIPT_CHARS, Call, Program, sample
from .http import Req, Resp
from .model import encode_pairs

MAX_DOCUMENT = MAX_SCRIPT_CHARS     # bytes of one script, map or manifest, however many answers it takes
MAX_PIECES = 16                     # Range requests per document
MAX_BASES = 2                       # base URLs tried for calls that do not show theirs
MAX_GUESSES = 40                    # such URLs per target
MANIFESTS = ("asset-manifest.json", ".vite/manifest.json", "manifest.json", "ngsw.json", "mf-manifest.json")

# ── sample values ────────────────────────────────────────────────────────────

_SAMPLES = (
    (r"e-?mail", "user@example.com"), (r"uuid|guid", "00000000-0000-4000-8000-000000000001"),
    (r"date|birth|dob", "2024-01-15"), (r"phone|mobile|^tel", "+12025550100"), (r"lang|locale", "en"),
    (r"url|uri|website|link|redirect|callback", "https://example.com/"), (r"zip|postal|postcode", "10001"),
)
_TYPES = {"number": "1", "range": "1", "date": "2024-01-15", "datetime-local": "2024-01-15T10:00", "month": "2024-01",
          "week": "2024-W03", "time": "10:00", "email": "user@example.com", "url": "https://example.com/",
          "tel": "+12025550100", "color": "#000000", "checkbox": "on", "radio": "on", "password": "Example-Pass-1"}


def sample_value(name: str, kind: str = "", default: str = "1") -> str:
    """Harmless value for a field or placeholder, from its input type, then its name."""
    if kind in _TYPES:
        return _TYPES[kind]
    return next((v for pattern, v in _SAMPLES if re.search(pattern, name[:100], re.I)), default)


_REDACTED = re.compile(r"\[redacted|%5Bredacted|%E2%80%A6|…", re.I)


def fill_placeholders(url: str) -> str:
    """``/u/{id}?q={term}`` with sample values; "" when the URL cannot be completed."""
    def expand(m):          # RFC 6570 {?a,b} and {&a,b}
        names = [n.strip("*") for n in m.group(2).split(",") if n.strip("*")]
        return m.group(1) + encode_pairs((n, sample_value(n)) for n in names)
    url = re.sub(r"\{([?&])([\w.,*-]{1,200})\}", expand, url)
    url = re.sub(r"\{([^{}/?#]{1,80})\}", lambda m: quote(sample_value(m.group(1)), safe="@"), url)
    head, sep, query = url.partition("?")
    head = head.split("*", 1)[0]
    if "{" in url or _REDACTED.search(head):
        return ""
    if sep and _REDACTED.search(query):          # the extractor masks secrets: put a sample there
        query = "&".join(f"{p.split('=', 1)[0]}=1" if _REDACTED.search(p) else p for p in query.split("&"))
    return head + sep + query


def _query_value(name: str) -> str:
    value = sample(name)
    return sample_value(name) if value == "test" or isinstance(value, list) else str(value).lower() if isinstance(value, bool) else str(value)


def to_request(call: Call) -> Optional[Req]:
    """The request a call describes, with sample values where the code has variables. None without a usable address."""
    url = fill_placeholders(call.url) if call.url and "{" not in urlsplit(call.url).netloc else ""
    if not url:
        return None
    if call.query:
        url += ("&" if "?" in url else "?") + encode_pairs((k, _query_value(k) if v is None else v) for k, v in call.query)
    url = re.sub(r"^ws(?=s?://)", "http", url)
    method = call.method or "GET"
    if call.body is None or method in ("GET", "HEAD"):
        return Req(url, method)
    if call.body_type == "json":
        return Req(url, method, (("Content-Type", "application/json"),), json.dumps(call.body, ensure_ascii=False, separators=(",", ":")))
    # Multipart forms are url-encoded too, as in the crawler: most frameworks read both.
    flat = [(k, json.dumps(v) if isinstance(v, (dict, list, bool)) else str(v)) for k, v in call.body.items()] if isinstance(call.body, dict) else []
    return Req(url, method, (("Content-Type", "application/x-www-form-urlencoded"),), encode_pairs(flat))


# ── ids the target showed ───────────────────────────────────────────────────

_WRAPPER_KEY = frozenset("items data results rows list edges nodes node content records result payload response entries hits values".split())
_ABOUT_ME = re.compile(r"(?:me|self|profile|account|whoami|session|current[_-]?user)", re.I)
_ID_KEY = re.compile(r"(?:(\w{0,40}?)_?(?:[iI]d|ID|uuid|UUID|guid|slug))")


def _thing(name: str) -> str:
    """``Orders``, ``order`` and ``orderId`` are the same kind of object."""
    name = re.sub(r"[^a-z]", "", name.lower())
    return name[:-3] + "y" if name.endswith("ies") else name[:-1] if name.endswith("s") and not name.endswith("ss") else name


class Ids:
    """Ids in the JSON answers of this account, by kind of object, so that ``/orders/{id}`` is asked for one that exists."""

    def __init__(self):
        self.found: dict = {}

    def learn(self, url: str, text: str) -> None:
        try:
            todo = deque([(self._kind(url), json.loads(text))])
        except (ValueError, RecursionError):
            return
        for _ in range(5000):
            if not todo:
                break
            kind, node = todo.popleft()
            if isinstance(node, list):
                todo.extend((kind, v) for v in node[:50])
            elif isinstance(node, dict):
                for key, value in list(node.items())[:200]:
                    if isinstance(value, (dict, list)):
                        todo.append((kind if key.lower() in _WRAPPER_KEY else _thing(key), value))
                        continue
                    m = _ID_KEY.fullmatch(key)
                    if m and isinstance(value, (str, int)) and not isinstance(value, bool) and re.fullmatch(r"[\w-]{1,64}", str(value)):
                        known = self.found.setdefault(_thing(m[1] or "") or kind, [])
                        if str(value) not in known and len(known) < 20 and len(self.found) < 500:
                            known.append(str(value))

    @staticmethod
    def _kind(url: str) -> str:
        names = [p for p in urlsplit(url).path.split("/") if p and not re.search(r"\d", p)]
        return "user" if names and _ABOUT_ME.fullmatch(names[-1]) else _thing(names[-1]) if names else ""

    def fill(self, url: str) -> str:
        """``url`` with known ids in the placeholders of its path; "" when none of them is known."""
        head, sep, query = url.partition("?")
        parts, hit = head.split("/"), False
        for at, part in enumerate(parts):
            m = re.fullmatch(r"\{([\w.]{1,80})\}", part)
            if m:
                named = _ID_KEY.fullmatch(m[1])
                own = self.found.get(_thing(named[1])) if named and named[1] else None
                known = own or self.found.get(_thing(parts[at - 1]))
                if known:
                    parts[at], hit = known[0], True
        return "/".join(parts) + sep + query if hit else ""


    def fill_body(self, body: Any, depth: int = 0) -> Any:
        """The same for properties such as ``account_id`` that hold a sample value."""
        if isinstance(body, list):
            return [self.fill_body(v, depth + 1) for v in body] if depth < 6 else body
        if not isinstance(body, dict) or depth > 5:
            return body
        out = {}
        for key, value in body.items():
            m = _ID_KEY.fullmatch(key) if value == sample(key) else None
            known = self.found.get(_thing(m[1])) if m and m[1] else None
            out[key] = (int(known[0]) if known[0].isdigit() and len(known[0]) < 16 else known[0]) if known else self.fill_body(value, depth + 1)
        return out


# ── all scripts of one target ────────────────────────────────────────────────

_LOCATION_BAG = re.compile(r"([\w$]{1,40})\s{0,3}=\s{0,3}new\s{1,3}URLSearchParams\(\s{0,3}(?:window\.|document\.|self\.)?(?:location|\w{1,3}\.search)")
_PAGE_PARAM = re.compile(
    r"(?:\bsearchParams|\bURLSearchParams\([^()]{0,80}\)|useSearchParams\(\)(?:\[0\])?|\bqueryParamMap|\bqueryParams)\s{0,2}\.(?:get|has|getAll)\(\s{0,2}[\"'`]([\w.-]{1,60})[\"'`]"
    r"|\broute\.query\.([A-Za-z_]\w{0,60})|\brouter\.query\.([A-Za-z_]\w{0,60})")
_SCHEMA_KEY = re.compile(r"[{,]\s{0,20}([A-Za-z_]\w{1,40})\s{0,2}:\s{0,2}[a-zA-Z_$]{1,3}\.(?:coerce\.\w{3,10}|string|number|boolean|enum|email|uuid|nativeEnum)\(")


def parameter_names(text: str, limit: int = 300) -> list:
    """Names that code reads from the page's address, and keys of zod/yup schemas: worth trying as parameters."""
    names = {next(g for g in m.groups() if g): None for m in _PAGE_PARAM.finditer(text)}
    for m in list(_LOCATION_BAG.finditer(text))[:20]:
        for got in re.finditer(r"(?<![\w$.])" + re.escape(m[1]) + r"\.(?:get|has|getAll)\([\"'`]([\w.-]{1,60})[\"'`]", text[m.end():m.end() + 20_000]):
            names[got[1]] = None
    names.update((m[1], None) for m in _SCHEMA_KEY.finditer(text))
    return list(names)[:limit]


class ScriptFacts:
    """Scripts in, requests out. ``take`` may be called again after more scripts were added."""

    def __init__(self):
        self.program = Program()
        self.params: dict = {}
        self._seen: set = set()
        self._taken = 0
        self._guessed: set = set()

    def add(self, text: str, source: str, document: str) -> bool:
        """False when the same text was added before."""
        mark = hashlib.sha256(text.encode("utf-8", "replace")).digest()
        if mark in self._seen or not text.strip():
            return False
        self._seen.add(mark)
        self.params.update(dict.fromkeys(parameter_names(text)))
        self.program.add(text, source, document)
        return True

    @property
    def notes(self) -> list:
        return self.program.notes

    def take(self) -> tuple:
        """``(calls, other)``: new requests, and the new URL-looking text that no call explains (``Endpoint``)."""
        calls = self.program.analyze()
        other = self.program.endpoints[self._taken:]
        self._taken = len(self.program.endpoints)
        known = {urlsplit(c.url).path for c in self.program.calls.values()}
        bases = [urlsplit(b).path.rstrip("/") for b in self.program.bases]

        def explained(e) -> bool:
            """The constant a base was built from, or the unresolved spelling of a call that was resolved."""
            path = urlsplit(e.url_or_path).path
            return not e.method and (path.rstrip("/") in bases or path.startswith("/") and any(b and b + path in known for b in bases))
        return calls, [e for e in other if e.kind == "route-definition" or not explained(e)]

    def bases(self) -> list:
        """The bases most calls of these scripts use, at most ``MAX_BASES``."""
        return [b for b, _ in sorted(self.program.bases.items(), key=lambda p: -p[1]) if len(b.strip("/")) > 1][:MAX_BASES]

    def guesses(self, endpoints: Iterable) -> list:
        """``(base, Call)`` for calls whose base is not visible, with each base seen in these scripts."""
        out = []
        loose = [*self.program.unresolved.values(), *self.program.loose.values()]
        loose += [Call(e.method, "", e.url_or_path.partition("?")[0], tuple((p, None) for p in e.params), confidence=e.confidence, source=e.source,
                       line=e.line, column=e.column)
                  for e in endpoints if e.kind != "route-definition" and re.match(r"/(?!/)|(?:\{\w+\})+/", e.url_or_path)]
        for call in loose:
            path = re.sub(r"^(?:\{[\w.]+\})+", "", call.path).partition("?")[0]
            for base in self.bases():
                mark = (call.method, base + path)
                if mark in self._guessed or path.startswith(urlsplit(base).path.rstrip("/") + "/") or len(self._guessed) >= MAX_GUESSES:
                    continue
                document = next((m.document for m in self.program.mods if m.url == call.source), "") or next((m.document for m in self.program.mods), "")
                url = urljoin(document, base.rstrip("/") + path)
                if (call.method, re.sub(r"\{\w+\}", "{}", url)) in {k[:2] for k in self.program.calls}:
                    continue
                self._guessed.add(mark)
                out.append((urljoin(document, base.rstrip("/") + "/"), replace(call, url=url, base=base, confidence=min(call.confidence, 0.4))))
        return out


# ── documents the sender cut ─────────────────────────────────────────────────

def body_size(resp: Resp) -> int:
    """Bytes received; -1 when that cannot be told (undecodable text and no raw bytes)."""
    if resp.raw:
        return len(resp.raw)
    text = resp.body.rstrip("\ufffd")           # a character cut in the middle
    return -1 if "\ufffd" in text else len(text.encode("utf-8", "surrogatepass"))


def is_cut(resp: Resp) -> bool:
    """The body is not complete: the sender said so, it is shorter than announced, or exactly as long as a limit."""
    if resp.truncated:
        return True
    size, length = body_size(resp), resp.header("content-length")
    if length.isdigit() and not resp.header("content-encoding"):
        return int(length) > max(size, len(resp.body)) + 16
    return size >= 250_000 and (size % 100_000 == 0 or size % 65_536 == 0)


def read_whole(client: Any, url: str, resp: Resp, limit: int = MAX_DOCUMENT) -> tuple:
    """``(text, complete)`` of a document whose first answer is ``resp``."""
    text, size = resp.body, body_size(resp)
    if not is_cut(resp):
        return text, True
    if size <= 0 or resp.header("content-encoding"):
        return text, False
    data = resp.raw or text.rstrip("\ufffd").encode("utf-8", "surrogatepass")
    for _ in range(MAX_PIECES):
        if len(data) >= limit:
            return data[:limit].decode("utf-8", "replace"), False
        etag = resp.header("etag")
        headers = [("Range", f"bytes={len(data)}-{limit - 1}")] + ([("If-Range", etag)] if etag[:1] == '"' else [])
        got = client.send(Req(url, headers=headers))
        place = re.fullmatch(r"bytes (\d+)-(\d+)/(\d+|\*)", got.header("content-range").strip())
        if got.status == 416:
            return data.decode("utf-8", "replace"), True
        if not got.ok or got.status != 206 or not place or int(place[1]) != len(data):
            break                                   # no Range support: what there is stays
        piece = got.raw or (got.body.rstrip("\ufffd").encode("utf-8", "surrogatepass") if body_size(got) > 0 else b"")
        if not piece:
            break
        data += piece
        if place[3].isdigit() and len(data) >= int(place[3]):
            return data.decode("utf-8", "replace"), True
    return data.decode("utf-8", "replace"), False


def windows(text: str, source: str) -> list:
    """``(text, source)`` pieces no longer than the analyzers read, cut where a statement ends."""
    if len(text) <= MAX_INPUT_CHARS:
        return [(text, source)]
    out, at = [], 0
    while at < len(text):
        end = at + MAX_INPUT_CHARS
        if end < len(text):
            end = max(text.rfind(c, at + MAX_INPUT_CHARS // 2, end) for c in ";}\n") + 1 or end
        out.append((text[at:end], source if not at else f"{source} (from character {at})"))
        at = end
    return out


# ── build manifests ──────────────────────────────────────────────────────────

_ASSET_DIR = re.compile(r"/(?:static|assets?|_next|_nuxt|build|dist|js|scripts?|bundles?|chunks?)/", re.I)


def app_roots(scripts: Iterable[str]) -> list:
    """Directories where a build puts its manifest: above ``/static/js/`` or ``/assets/``, else beside the script."""
    out: dict = {}
    for url in scripts:
        u = urlsplit(url)
        m = _ASSET_DIR.search(u.path)
        out.setdefault(f"{u.scheme}://{u.netloc}{u.path[:m.start()] if m else u.path.rpartition('/')[0]}/")
    return list(out)[:2]


def manifest_scripts(text: str, url: str) -> list:
    """Scripts and source maps named by a build manifest (CRA, Vite, Angular, module federation ...); [] for other JSON."""
    try:
        todo = deque([json.loads(text)])
    except (ValueError, RecursionError):
        return []
    root = url.partition(".vite/")[0] if ".vite/" in url else url
    out: dict = {}
    for _ in range(50_000):
        if not todo or len(out) >= 2000:
            break
        node = todo.popleft()
        if isinstance(node, dict):
            todo.extend(node.values())
        elif isinstance(node, list):
            todo.extend(node)
        elif isinstance(node, str) and re.fullmatch(r"[\w@./:~%+=\[\]()-]{1,300}\.m?js(?:\.map)?", node) and "node_modules" not in node:
            out[urljoin(root, node)] = None
    return list(out)
