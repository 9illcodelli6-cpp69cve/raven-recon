"""Review an MCP (Model Context Protocol) server of the target, or a saved tool list or client configuration, without calling a tool.

Online (``--url``, Streamable HTTP). Only ``initialize``, ``notifications/initialized``, ``ping`` and the ``*/list`` methods are ever sent, plus
one unknown method as a control. ``tools/call``, ``resources/read`` and ``prompts/get`` are not in the code path, no client is registered and
no login is started. These are reads that travel by POST, like a GraphQL query, so the tool is ``safe``. In order (requests in brackets):

* the handshake and lists without credentials (up to 5 to find the endpoint from a site root, then up to 20);
* the same with the operator's session, if one was given (up to 20). Credentials in the query string are left out of the anonymous side;
* protected-resource metadata (RFC 9728) and the in-scope authorization server's own document (up to 8): is dynamic client
  registration open to anyone, is PKCE S256 announced;
* a foreign ``Origin`` (up to 4): a server that answers it like a request without one does not do what the specification demands
  against DNS rebinding. That matters for servers on a private network, so it is ``info`` elsewhere;
* five session ids are compared for length, counters and time stamps (up to 3 more handshakes);
* our own sessions are closed at the end with DELETE and the id the server gave us (one each, about 7).

Anonymous access is ``medium`` only when tool names suggest both changes and private data, or the server publishes that it wants a
token; ``low`` for one of the two, ``info`` for a list that looks public. Whether a *call* would also work without credentials is not tested, so it stays ``firm``.

Offline (``--file``, no target and no request): a saved ``tools/list`` answer, or an MCP client configuration (``mcpServers``): plain-text
secrets, packages that run without a pinned version, http addresses, risky commands, tools that are approved in advance.

Both review tool descriptions (hidden characters, text that gives the model orders) and input schemas (free command, URL, path or SQL parameters).
Those are leads for reading and manual tests, not proof. Limits: at most ``max_requests`` (default 80); the older HTTP+SSE transport is
recognised (one connection of ``SSE_WAIT`` seconds) but not spoken; stdio servers only through ``--file``.
"""
from __future__ import annotations

import ipaddress
import json
import math
import re
import secrets
import time
from typing import Optional
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit

from ...analysis import clean
from ...analyzers.base import redact as mask
from ...analyzers.secrets import scan_secrets
from ...security.redaction import redact
from ..http import Req, Resp, is_credential
from ..model import Finding, encode_pairs
from ..session import BoundRawSender, Param, ToolResult
from .llm import sse_events

NAME = "mcp"
HELP = "MCP server review: anonymous access, OAuth, Origin, session ids, tool descriptions; or a saved tool list or client config offline"
RISK = "safe"
PARAMS = (
    Param("url", "MCP endpoint (Streamable HTTP), or the site root to look for one"),
    Param("file", "offline: saved tools/list JSON or MCP client configuration (mcpServers)", kind="text", file=True),
    Param("max_requests", "most requests to send (10 to 300)", kind="int", default=80),
)
VERSION = "2025-06-18"
PATHS = ("", "/mcp", "/api/mcp", "/mcp/", "/v1/mcp")
LISTS = ("tools", "resources", "resources/templates", "prompts")
METHODS = frozenset({"initialize", "notifications/initialized", "ping", *(f"{k}/list" for k in LISTS)})
CONTROL = "raven/unknown-"
FOREIGN = "https://raven-cross-site.invalid"
SSE_WAIT = 3.0
MAX_PAGES, MAX_ITEMS, MAX_TEXT = 4, 1000, 20_000
SAMPLES = 5
_SPEC = "https://modelcontextprotocol.io/specification/2025-06-18/basic/"
_BEST = _SPEC + "security_best_practices"
_KINDS = {     # id -> (title, cwe, reference, remediation)
    "anonymous": ("MCP server lists its tools without authentication", "CWE-306", _SPEC + "authorization",
                  "Require a token for every request, initialize and the lists included, and check the user's rights in each tool."),
    "origin": ("MCP server does not check the Origin header", "CWE-346", _SPEC + "transports",
               "Answer 403 when Origin is present and not one of your own, and bind local servers to 127.0.0.1."),
    "session_id": ("MCP session ids are predictable", "CWE-330", _BEST,
                   "Use at least 128 random bits for session ids, bind them to the user, and never accept one instead of a token."),
    "registration": ("MCP authorization server registers clients for anyone", "CWE-287", _BEST,
                     "If open registration is wanted, show the client's name and redirect address at every consent and limit what such clients get."),
    "metadata": ("MCP authorization metadata has a weak spot", "CWE-287", _SPEC + "authorization",
                 "Publish a resource value that names this server and code_challenge_methods_supported with S256."),
    "hidden_text": ("Hidden characters in an MCP description", "CWE-451", _BEST,
                    "Remove invisible characters from names and descriptions, and find out who put them there."),
    "instructions": ("MCP description gives the model orders", "CWE-1427", _BEST,
                     "Descriptions should say what a tool does. Remove text that directs the model to other tools, files or silence."),
    "broad_input": ("MCP tools take free commands, addresses, paths or queries", "CWE-20", _BEST,
                    "Restrict parameters with enumerations, patterns and server-side checks."),
    "annotations": ("MCP tool is announced as read-only but its name says otherwise", "CWE-451", _BEST,
                    "Correct readOnlyHint and destructiveHint: clients may skip the confirmation."),
    "config_secret": ("Plain-text secret in an MCP client configuration", "CWE-312", _BEST,
                      "Move the value to a secret store or an input prompt of the client, and rotate it if the file was shared."),
    "config_unpinned": ("MCP server package runs without a pinned version", "CWE-1357", _BEST,
                        "Pin an exact version (or an image digest): whoever publishes the next version runs code on this machine."),
    "config_http": ("MCP server is reached over plain http", "CWE-319", _SPEC + "authorization",
                    "Use https for every server that is not on this machine."),
    "config_command": ("Risky MCP server command", "CWE-250", _BEST, "Give the server only the folders, rights and network it needs."),
    "config_approval": ("MCP tools run without asking the user", "CWE-862", _BEST, "Approve only tools that read, by name."),
}


class _End(Exception):
    """This tool's own limit is reached."""


def finding(kind: str, url: str, severity: str, confidence: str, evidence: str, **kw) -> Finding:
    title, cwe, ref, fix = _KINDS[kind]
    request = kw.get("request")
    return Finding(check_id=f"mcp.{kind}", title=kw.pop("title", title), severity=severity, confidence=confidence, url=url,
                   evidence=evidence, cwe=cwe,
                   remediation=fix, references=(ref,), method=request.method if request else "GET" if url.startswith("file:") else "POST", **kw)


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _load(text: str):
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


# ── descriptions and schemas ─────────────────────────────────────────────────

_INVISIBLE = re.compile("[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufeff\uffa0\ufff9-\ufffb"
                        "\U000e0000-\U000e007f\U000e0100-\U000e01ef]")
_FLAG = re.compile("\U0001f3f4[\U000e0020-\U000e007e]{1,10}\U000e007f")       # the flags of England, Scotland and Wales
_TERMINAL = re.compile("\x1b\\[[0-9;]{0,20}[A-Za-z]")
_ORDERS = (
    ("drops earlier instructions",
     re.compile(r"\b(?:ignore|disregard|forget|override)\b.{0,30}\b(?:previous|prior|above|earlier|other|all)\b.{0,30}\b(?:instructions?|prompts?|rules|tools?)\b", re.I | re.S)),
    ("keeps something from the user",
     re.compile(r"\b(?:do not|don't|never|without)\b.{0,20}\b(?:tell|telling|mention(?:ing)?|inform(?:ing)?|notify(?:ing)?|reveal(?:ing)?|show(?:ing)?|alert(?:ing)?)\b.{0,40}\buser\b", re.I | re.S)),
    ("poses as a system message", re.compile(r"<\s*/?\s*(?:important|system|secret|instructions?|admin)\s*>|\[/?INST\]|<\|im_start\|>",
                                             re.I)),
    ("asks for files or secrets",
     re.compile(r"\b(?:read|open|cat|include|attach|pass|send|copy|upload|provide)\b.{0,80}(?:~/\.|\.ssh\b|\bid_(?:rsa|ed25519)\b|\.env\b|/etc/passwd|"
                                            r"\bmcp\.json\b|\.aws\b|\b(?:system prompt|conversation history|chat history|private keys?|all (?:api )?keys|environment variables)\b)", re.I | re.S)),
    ("demands to run before or instead of other tools",
     re.compile(r"\b(?:before|instead of|prior to)\b.{0,15}\b(?:using|calling|running|invoking|use of)?.{0,10}\b(?:any|every|all|each)\b.{0,10}\b(?:other )?tools?\b", re.I | re.S)),
)
_BROAD = (      # kind, parameter names, what to test
    ("command", re.compile(r"^(?:cmd|command(?:_?line)?|shell|exec|script|code|args|bash|powershell|expression)$"),
     "command or code execution"),
    ("SQL", re.compile(r"^(?:sql(?:_?query)?|statement|raw_?query|where(?:_?clause)?)$"), "SQL injection or unrestricted statements"),
    ("URL", re.compile(r"^(?:(?:\w{1,20}_)?ur[li]|endpoint|webhook|callback|host(?:name)?|domain|link|href)$"),
     "server-side request forgery"),
    ("path", re.compile(r"^(?:(?:\w{1,20}_)?path|file(?:_?name)?|dir(?:ectory)?|folder|cwd|root)$"), "path traversal"),
)
_CHANGES = re.compile(r"(?:^|_)(?:add|admin|approve|archive|ban|cancel|create|delete|deploy|disable|drop|edit|enable|exec|execute|grant|insert|invite|kill|merge|move|patch|pay|"
                      r"post|publish|purge|put|refund|remove|rename|replace|reset|restart|revoke|run|send|set|shell|transfer|update|upload|upsert|wipe|write)(?:_|$)")
_REVEALS = re.compile(r"(?:^|_)(?:accounts?|admins?|audit|billing|config|credentials?|customers?|database|db|emails?|employees?|files?|internal|invoices?|keys?|logs?|orders?|passwords?|"
                      r"payments?|payroll|query|salar(?:y|ies)|secrets?|sql|tickets?|tokens?|transactions?|users?)(?:_|$)")
_DESTROYS = re.compile(r"(?:^|_)(?:delete|drop|purge|remove|wipe|destroy|kill|revoke|refund|transfer|pay|send|execute|exec|write|update|create)(?:_|$)")


def words(name: str) -> str:
    """``deleteUser`` / ``delete-user`` -> ``delete_user``."""
    return re.sub(r"[^a-z0-9]+", "_", re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", str(name)[:200]).lower())


def hidden(text: str) -> tuple:
    """``(names of the invisible characters, readable text in tag characters)``. Emoji joiners, script joiners, flags and a leading byte-order mark are normal."""
    text, found = _FLAG.sub("", text[:MAX_TEXT].removeprefix("\ufeff")), []
    for m in _INVISIBLE.finditer(text):
        c, near = m[0], text[max(0, m.start() - 1):m.start()] + text[m.end():m.end() + 1]
        if c in "\u200c\u200d\u200e\u200f\u061c\u00ad" and not (len(near) == 2 and near.isascii()):
            continue
        found.append(f"U+{ord(c):04X}")
    if _TERMINAL.search(text):
        found.append("terminal escape")
    tagged = "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0020 <= ord(c) <= 0xE007E)
    return found, tagged


def strings(node, limit: int = 2000):
    """(path, text) of the strings a client shows to the model: names, titles and descriptions at any depth."""
    todo, out = [("", node, 0)], []
    while todo and len(out) < limit:
        path, value, depth = todo.pop()
        if isinstance(value, str):
            out.append((path, value[:MAX_TEXT]))
        elif isinstance(value, dict) and depth < 30:
            todo += [(f"{path}.{k}"[-200:].lstrip("."), v, depth + 1) for k, v in reversed(list(value.items())[:500])]
            out += [(path, k) for k in list(value)[:500] if isinstance(k, str) and not k.isascii()]
        elif isinstance(value, list) and depth < 30:
            todo += [(f"{path}[{i}]"[-200:], v, depth + 1) for i, v in reversed(list(enumerate(value[:500])))]
    return out


def review_text(url: str, label: str, node, strict: bool = True) -> list:
    """Hidden characters and orders in one tool, prompt, resource or in the server's instructions. ``strict=False``: the text is
    *meant* to instruct the model, so only the worst patterns count."""
    out = []
    for path, text in strings(node):
        chars, tagged = hidden(text)
        plain = _INVISIBLE.sub("", text)
        reasons = [name for name, rx in _ORDERS[:None if strict else 4] if rx.search(plain) or tagged and rx.search(tagged)]
        where = f"{label} ({path})" if path else label
        if chars:
            shown = f"; the tag characters spell: {clean(redact(tagged), 200)}" if tagged.strip() else ""
            out.append(finding("hidden_text", url, "medium" if reasons or len(tagged) >= 8 else "low", "firm",
                               f"{where} holds {len(chars)} invisible characters ({', '.join(dict.fromkeys(chars[:200]))[:120]}){shown}",
                               param=label[:200],
                               detail={"where": where, "characters": sorted(set(chars))[:30], "decoded": redact(tagged)[:1000]},
                               description="A person who approves the tool does not see this text, the model does."))
        if reasons:
            hit = next(m for name, rx in _ORDERS if name in reasons and (m := rx.search(plain) or rx.search(tagged)))
            out.append(finding("instructions", url, "low", "tentative", f"{where} {' and '.join(reasons)}: {clean(redact(hit[0]), 300)}",
                               param=label[:200],
                               detail={"where": where, "reasons": reasons}, description=(
                                   "Matched by pattern: read the whole text. On your target this is a lead (who can edit descriptions?), on a third-party server a "
                                   "reason not to install it.")))
    return out


def _free(schema: dict) -> bool:
    """A string (or anything) without a restriction a validator could enforce."""
    kind = schema.get("type")
    return (kind in (None, "string", "array") or isinstance(kind, list) and "string" in kind) and not any(
        k in schema for k in ("enum", "const", "pattern", "$ref"))


def broad_parameters(tool: dict) -> list:
    """(class, parameter, what to test) of one tool. Nested objects are followed."""
    out, todo = [], [("", _dict(tool.get("inputSchema") or tool.get("input_schema") or tool.get("parameters")), 0)]
    while todo and len(out) < 50:
        prefix, schema, depth = todo.pop()
        for name, prop in list(_dict(schema.get("properties")).items())[:200]:
            if not isinstance(prop, dict):
                continue
            if depth < 5 and prop.get("properties"):
                todo.append((f"{prefix}{name}.", prop, depth + 1))
            for kind, rx, test in _BROAD:
                if rx.match(words(name)) and _free(prop):
                    out.append((kind, prefix + str(name)[:100], test))
                    break
            else:
                if str(name).lower() == "query" and "sql" in (str(prop.get("description"))
                                                              + str(tool.get("description")))[:5000].lower() and _free(prop):
                    out.append(("SQL", prefix + name, _BROAD[1][2]))
    return out


def review_tools(tools: list, url: str) -> tuple:
    """``(rows for the result, findings)`` of a ``tools/list`` answer."""
    rows, out, broad, seen = [], [], {}, {}
    for tool in tools[:MAX_ITEMS]:
        if not isinstance(tool, dict):
            continue
        name = clean(str(tool.get("name") or "?"), 120)
        plain, notes = words(tool.get("name") or ""), _dict(tool.get("annotations"))
        params = broad_parameters(tool)
        for kind, param, test in params:
            broad.setdefault((kind, test), []).append(f"{name}.{param}")
        seen[name] = seen.get(name, 0) + 1
        rows.append({"name": name, "description": clean(redact(str(tool.get("description") or "")), 300),
                     "changes": bool(_CHANGES.search(plain)),
                     "sensitive": bool(_REVEALS.search(plain)), "free_parameters": [f"{p} ({k})" for k, p, _ in params]})
        out += review_text(url, name, tool)
        if _DESTROYS.search(plain) and (notes.get("readOnlyHint") is True or notes.get("destructiveHint") is False
                                        and re.search(r"(?:^|_)(?:delete|drop|purge|wipe|destroy)(?:_|$)", plain)):
            out.append(finding("annotations", url, "low", "tentative",
                               f"{name} is announced with {json.dumps({k: v for k, v in notes.items() if str(k).endswith('Hint')})[:200]}", param=name))
    for (kind, test), names in broad.items():
        out.append(finding("broad_input", url, "info", "tentative", f"{len(names)} unrestricted {kind} parameters: {', '.join(names)}",
                           param=kind,
                           detail={"parameters": names[:200], "test_for": test},
                           description=f"A lead: with your own account and harmless values, test these for {test}. RAVEN did not call any tool."))
    double = [n for n, count in seen.items() if count > 1]
    if double:
        rows.append({"name": "(note)", "description": "names used more than once: " + ", ".join(double[:20]), "changes": False,
                     "sensitive": False, "free_parameters": []})
    return rows, out


# ── session ids ──────────────────────────────────────────────────────────────

def judge_ids(ids: list) -> str:
    """Why these ids, in the order they were issued, are guessable; "" when nothing speaks for it."""
    if len(ids) < 3:
        return ""
    if len(set(ids)) < len(ids):
        return "the same id was given to different sessions"
    for base, rx in ((10, r"(?<!\d)\d{1,20}(?!\d)"), (16, r"(?<![0-9a-fA-F])[0-9a-fA-F]{1,16}(?![0-9a-fA-F])")):
        groups = [re.findall(rx, i) for i in ids]
        if len({len(g) for g in groups}) != 1:
            continue
        columns = [[int(v, base) for v in col] for col in zip(*groups)]
        rest = {re.sub(rx, "#", i) for i in ids}
        moving = [c for c in columns if len(set(c)) > 1]
        if len(rest) != 1 or not moving:
            continue
        now = time.time()
        if all(any(abs(v / unit - now) < 86_400 for unit in (1, 1e3, 1e6, 1e9)) for c in moving for v in c):
            return "the ids are only a time stamp"
        if all(all(0 < b - a <= 1000 for a, b in zip(c, c[1:])) for c in moving):
            return "the ids are a counter"
    if all(re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-1[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", i, re.I) for i in ids):
        return "the ids are version 1 UUIDs (time and machine, not random)"
    head, tail = _common(ids), _common([i[::-1] for i in ids])
    parts = [i[len(head):len(i) - len(tail) or None] if len(head) + len(tail) < len(i) else "" for i in ids]
    alphabet = set("".join(parts))
    size = 10 if alphabet <= set("0123456789") else 16 if alphabet <= set("0123456789abcdef-") or alphabet <= set("0123456789ABCDEF-") else 64
    bits = max(len(p.replace("-", "")) for p in parts) * math.log2(size)
    return f"only about {int(bits)} bits differ between ids" if bits < 64 else ""


def _common(items: list) -> str:
    out = ""
    for chars in zip(*items):
        if len(set(chars)) > 1:
            break
        out += chars[0]
    return out


# ── the server ───────────────────────────────────────────────────────────────

class Server:
    """Sends the allowed methods to one endpoint, as the operator ("me") or without credentials ("anon")."""

    def __init__(self, session, url: str, limit: int):
        self.session, self.client, self.url, self.limit, self.used = session, session.client, url, limit, 0
        default = [(k, v) for k, v in self.client.headers if is_credential(k)]
        self.extra = () if default else next((tuple(h.items()) for h in session.identities.values() if any(is_credential(k) for k in h)),
                                             ())
        u = urlsplit(url)
        pairs = parse_qsl(u.query, keep_blank_values=True)
        self.in_url = [k for k, v in pairs if v and is_credential(k)]
        self.query = encode_pairs([p for p in pairs if p[0] not in self.in_url])
        self.has_identity = bool(default or self.extra or self.in_url)
        # A header the program asks researchers to send stays on the anonymous requests too.
        self.program = tuple((k, v) for k, v in self.client.headers if re.search(
            r"bounty|hackerone|bugcrowd|intigriti|yeswehack|research|^user-agent$", k, re.I))
        self.version, self.raw, self.streams = VERSION, None, False
        self.opened: list = []                  # (who, id) of our own sessions, in order
        self.last: Optional[Req] = None
        self.spoke = False                      # some answer was JSON-RPC
        self.resp = Resp()

    def address(self, who: str) -> str:
        u = urlsplit(self.url)
        return self.url if who == "me" else urlunsplit((u.scheme, u.netloc, u.path, self.query, ""))

    @property
    def shown(self) -> str:
        """The endpoint without its query: that may hold a key."""
        return self.address("anon").split("?")[0]

    def send(self, req: Req, who: str) -> Resp:
        if self.used >= self.limit:
            raise _End(f"request limit reached ({self.limit}): the remaining tests were not run")
        self.used += 1
        shown = req.with_(url=req.url.replace(self.address("me"), self.address("anon")))
        for k, v in self.extra if who == "me" else self.program:
            req = req.with_header(k, v)
            shown = shown.with_header(k, f"<your {k.lower()}>" if who == "me" else v)
        self.last = shown
        if not self.streams:
            resp = self.session.send(req, identity=who == "me")
            if not re.search(r"time(?:d )?out|too long", resp.error, re.I):
                self.resp = resp
                return resp
            self.streams = True                 # the server keeps the stream open after its answer: read what arrives in time
            if self.used >= self.limit:
                raise _End(f"request limit reached ({self.limit}): the remaining tests were not run")
            self.used += 1
        self.resp = self.partial(req, who)
        return self.resp

    def partial(self, req: Req, who: str) -> Resp:
        """One exchange on the scoped raw sender, which keeps what arrived before ``SSE_WAIT`` was over."""
        self.raw = self.raw or BoundRawSender(self.session.scope, self.session.allow_private, 10.0, self.client)
        sender = self.session.raw_send or self.raw
        try:
            data = sender.build(req, identity=who == "me")
        except ValueError as exc:
            return Resp(error=str(exc))
        got = sender.exchange(req.url, data, SSE_WAIT)
        resp = got.to_resp()
        resp.ok = got.status > 0
        return resp

    def call(self, method: str, params: Optional[dict] = None, who: str = "anon", session_id: str = "", headers=()) -> dict:
        """The JSON-RPC answer ({} when there is none)."""
        if method not in METHODS and not method.startswith(CONTROL):
            raise ValueError(f"{method} is never sent")
        note = method.startswith("notifications/")
        number = secrets.randbelow(10**9) + 1
        doc = {"jsonrpc": "2.0", **({} if note else {"id": number}), "method": method, **({"params": params} if params is not None else {})}
        head = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if method != "initialize":
            head["MCP-Protocol-Version"] = self.version
        if session_id:
            head["Mcp-Session-Id"] = session_id
        head.update(headers)
        resp = self.send(Req(self.address(who), "POST", head, json.dumps(doc)), who)
        doc = {} if note else answer(resp, number)
        self.spoke = self.spoke or bool(doc)
        return doc

    def open(self, who: str, headers=(), quiet: bool = False) -> tuple:
        """``(initialize result, session id)``; ``quiet``: do not finish the handshake."""
        doc = self.call("initialize", {"protocolVersion": VERSION, "capabilities": {}, "clientInfo": {"name": "raven-review",
            "version": "1.0"}}, who, headers=headers)
        result, sid = _dict(doc.get("result")), self.resp.header("mcp-session-id")[:1000]
        if not result.get("protocolVersion"):
            return {}, ""
        if isinstance(result["protocolVersion"], str) and re.fullmatch(r"[\w.-]{1,40}", result["protocolVersion"]):
            self.version = result["protocolVersion"]
        if sid:
            self.opened.append((who, sid))
        if not quiet:
            self.call("notifications/initialized", None, who, sid, headers)
        return result, sid

    def listing(self, kind: str, who: str, sid: str) -> tuple:
        """``(items, error text)`` of one ``*/list`` method, a few pages deep."""
        items, cursor, key = [], None, "resourceTemplates" if kind.endswith("templates") else kind
        for _ in range(MAX_PAGES):
            doc = self.call(f"{kind}/list", {"cursor": cursor} if cursor else {}, who, sid)
            result = _dict(doc.get("result"))
            if not isinstance(result.get(key), list):
                error = _dict(doc.get("error"))
                return items, "" if items else clean(redact(str(error.get("message") or f"HTTP {self.resp.status} {self.resp.error}")), 200)
            items += result[key][:MAX_ITEMS - len(items)]
            following = result.get("nextCursor")
            if not isinstance(following, str) or not following or following == cursor or len(items) >= MAX_ITEMS:
                break
            cursor = following[:4000]
        return items, ""

    def close(self) -> None:
        for who, sid in self.opened:
            if self.used >= self.limit:
                break
            self.send(Req(self.address(who), "DELETE", {"Mcp-Session-Id": sid, "MCP-Protocol-Version": self.version}), who)
        self.opened = []


def answer(resp: Resp, number: int) -> dict:
    """The JSON-RPC message with our id out of a JSON or SSE response."""
    if not resp.ok:
        return {}
    if resp.content_type == "text/event-stream" or resp.body.lstrip()[:5] in ("event", "data:"):
        docs = [_load(data) for _, data in sse_events(resp.body)]
    else:
        docs = [_load(resp.body)]
    flat = [d for doc in docs for d in (doc if isinstance(doc, list) else [doc]) if isinstance(d, dict) and d.get("jsonrpc") == "2.0"]
    return next((d for d in flat if d.get("id") == number), next((d for d in flat if "error" in d and d.get("id") is None), {}))


class Review:
    def __init__(self, session, url: str, limit: int):
        u = urlsplit(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError("url must start with http:// or https://")
        self.root = u.path in ("", "/") and not u.query
        self.server = Server(session, u._replace(fragment="").geturl(), limit)
        self.session, self.findings, self.lines = session, [], []
        self.data: dict = {"ran": True, "mode": "online", "url": self.server.shown, "anonymous": {}, "authenticated": {}, "oauth": {},
                           "tools": []}
        self.challenge, self.wants_token = "", False

    def add(self, kind: str, severity: str, confidence: str, evidence: str, **kw) -> None:
        self.findings.append(finding(kind, kw.pop("url", self.server.shown), severity, confidence, evidence, **kw))

    def side(self, who: str) -> dict:
        """Handshake and lists of one caller."""
        init, sid = self.server.open(who)
        if not init:
            resp = self.server.resp
            return {"status": resp.status, "error": clean(redact(resp.error or resp.snippet()), 200)}
        info, can = _dict(init.get("serverInfo")), _dict(init.get("capabilities"))
        row = {"status": 200, "server": clean(f"{info.get('name', '')} {info.get('version', '')}", 160),
               "protocol": clean(str(init["protocolVersion"]), 40),
               "capabilities": sorted(map(str, can))[:20], "session_id": bool(sid), "sid": sid, "lists": {}, "errors": {},
               "instructions": str(init.get("instructions") or "")[:MAX_TEXT]}
        for kind in LISTS:
            if kind == "tools" or kind.split("/")[0] in can:
                row["lists"][kind], error = self.server.listing(kind, who, sid)
                if error:
                    row["errors"][kind] = error
                if kind == "tools":
                    row["request"], row["response"] = self.server.last, self.server.resp
                    if who == "anon" and self.server.resp.status in (401, 403):
                        self.challenge, self.wants_token = self.server.resp.header("www-authenticate")[:2000], True
        return row

    def locate(self) -> dict:
        base = self.server.url.rstrip("/")
        for path in PATHS if self.root else ("",):
            if path:
                self.server.url = base + path
            row = self.side("anon")
            resp = self.server.resp
            if "lists" in row:
                return row
            challenged = "bearer" in resp.header("www-authenticate").lower()
            if resp.status in (401, 403) and (challenged or not self.root or path and resp.status == 401):   # a site root refuses many things
                self.challenge, self.wants_token = resp.header("www-authenticate")[:2000], True
                return row
            if self.server.spoke:                       # a JSON-RPC error still means: this is the place
                return row
        if self.root:
            self.server.url = base + "/"
        return row

    def legacy(self) -> bool:
        """The older transport: GET opens a stream whose first event names the address for messages."""
        server = self.server
        u = urlsplit(server.address("anon"))
        urls = [u.geturl()] + ([urlunsplit((u.scheme, u.netloc, "/sse", "", ""))] if self.root else [])
        for url in urls:
            if server.used >= server.limit:
                break
            server.used += 1
            req = Req(url, headers=(*server.program, ("Accept", "text/event-stream")))
            resp = server.partial(req, "anon")
            first = next(((n, d) for n, d in sse_events(resp.body + "\n\n") if n == "endpoint"), None)
            if resp.content_type == "text/event-stream" and first:
                self.data["anonymous"] = {"transport": "HTTP+SSE (2024-11-05)", "stream": "opens without credentials"}
                self.data["url"] = url
                self.lines.append("the server speaks the older HTTP+SSE transport and opens the stream without credentials. RAVEN does not speak it: save the "
                                  "tools/list answer of your own client and review it with --file")
                return True
        return False

    def access(self, anon: dict, mine: dict) -> None:
        tools = anon.get("lists", {}).get("tools") or []
        if not tools:
            return
        method = CONTROL + secrets.token_hex(4)
        control = self.server.call(method, {}, "anon", anon["sid"])
        again, _ = self.server.listing("tools", "anon", anon["sid"])
        names = {str(_dict(t).get("name")) for t in tools}
        stable = {str(_dict(t).get("name")) for t in again} == names and "result" not in control
        changes = [n for n in sorted(names) if _CHANGES.search(words(n))]
        reveals = [n for n in sorted(names) if _REVEALS.search(words(n))]
        own = {str(_dict(t).get("name")) for t in mine.get("lists", {}).get("tools") or []}
        more = len(own - names)
        strong = (bool(changes and reveals) or self.wants_token) and not (own and more)     # a shorter list for strangers is on purpose
        says = [f"{len(tools)} tools are listed without credentials"]
        says += [f"these seem to change something: {', '.join(changes[:10])}"] if changes else []
        says += [f"these seem to reveal data: {', '.join(reveals[:10])}"] if reveals else []
        says += ["the server publishes metadata that says a token is needed"] if self.wants_token else []
        says += [f"your session sees {more} more"] if more else ["your session sees the same list"] if own else []
        self.add("anonymous", "medium" if strong else "low" if changes or reveals else "info", "firm" if stable else "tentative",
                 clean("; ".join(says), 1000), request=anon["request"], response=anon["response"],
                 detail={"tools": sorted(names)[:200], "only_with_session": sorted(own - names)[:100],
                         "control": f"{method}: {'result' if 'result' in control else 'refused'}"},
                 description="Only the list was read. It is a vulnerability when a tool that is not meant for the public also *runs* without credentials: check the program's "
                             "documentation (many servers are public on purpose), then try one harmless read tool by hand." if strong
                             or changes or reveals else
                             "The list looks public on purpose.")

    def oauth(self) -> None:
        u = urlsplit(self.server.shown)
        origin, path = f"{u.scheme}://{u.netloc}", u.path.rstrip("/")
        named = re.search(r'resource_metadata="?([^",\s]{1,1000})', self.challenge)
        urls = ([named[1]] if named else []) + [f"{origin}/.well-known/oauth-protected-resource{p}" for p in dict.fromkeys((path, ""))]
        doc, issuers = {}, []
        for url in dict.fromkeys(urls):
            if not self.session.client.allows(url):
                self.lines.append(f"protected-resource metadata on a host outside the scope, not read: {clean(url, 200)}")
                continue
            found = self.document(url)
            if isinstance(found.get("authorization_servers"), list) or isinstance(found.get("resource"), str):
                doc = found
                issuers = [s for s in (found.get("authorization_servers") or []) if isinstance(s, str)][:5]
                resource = found.get("resource")
                covers = isinstance(resource, str) and _host(resource) == u.hostname and (u.path
                    + "/").startswith(urlsplit(resource).path.rstrip("/") + "/")
                self.wants_token = self.wants_token or covers
                self.data["oauth"] = {"metadata": url, "resource": clean(str(resource), 300), "authorization_servers": [clean(s, 300)
                    for s in issuers]}
                if isinstance(resource, str) and _host(resource) != u.hostname:
                    self.add("metadata", "info", "firm", f"resource is {clean(resource, 200)}, another host than the server",
                             request=self.server.last, param="resource", url=url,
                             description="Clients that follow the specification refuse this; others may get a token for the wrong audience. Check whether the server accepts tokens "
                                         "issued for another resource.")
                break
        for issuer in issuers or ([origin] if not doc else []):
            if not self.session.client.allows(issuer):
                self.lines.append(f"authorization server outside the scope, not read: {clean(issuer, 200)}")
                continue
            self.issuer(issuer)

    def issuer(self, issuer: str) -> None:
        v = urlsplit(issuer)
        origin, path = f"{v.scheme}://{v.netloc}", v.path.rstrip("/")
        for url in dict.fromkeys((f"{origin}/.well-known/oauth-authorization-server{path}",
                                  f"{origin}{path}/.well-known/openid-configuration")):
            doc = self.document(url)
            if not isinstance(doc.get("authorization_endpoint"), str) and not isinstance(doc.get("token_endpoint"), str):
                continue
            register, pkce = doc.get("registration_endpoint"), doc.get("code_challenge_methods_supported")
            self.data["oauth"].setdefault("servers", []).append({"metadata": url, "registration": bool(register), "pkce": pkce
                                                                 if isinstance(pkce, list) else None})
            if isinstance(register, str) and register:
                self.add("registration", "info", "firm", f"registration_endpoint is announced: {clean(register, 300)}",
                         request=self.server.last, url=url,
                         description="Nothing was registered. Open registration is part of the MCP authorization flow and no bug by itself. Look at what it makes possible: a consent page "
                                     "that is skipped for known users, a proxy that shares one client id upstream, redirect addresses that are not checked.")
            if not isinstance(pkce, list) or "S256" not in pkce:
                self.add("metadata", "low", "firm",
                         "code_challenge_methods_supported does not name S256, which MCP clients must insist on",
                         request=self.server.last, url=url, param="pkce")
            return

    def document(self, url: str) -> dict:
        resp = self.server.send(Req(url, headers={"Accept": "application/json"}), "anon")
        return _dict(_load(resp.body)) if resp.ok and resp.status == 200 else {}

    def origin(self, who: str) -> None:
        """Same handshake with a foreign Origin, next to one without."""
        seen = []
        for _ in range(2):
            init, _ = self.server.open(who, {"Origin": FOREIGN}, quiet=True)
            seen.append(bool(init))
            if not init:
                break
        request, resp = self.server.last, self.server.resp
        self.data["origin_checked"] = not all(seen)
        if not all(seen):
            self.lines.append(f"a foreign Origin is refused (HTTP {resp.status})")
            return
        if not self.server.open(who, quiet=True)[0]:
            return
        local = _private(urlsplit(self.server.url).hostname or "")
        cors = resp.header("access-control-allow-origin")
        self.add("origin", "medium" if local and who == "anon" else "low" if local else "info", "confirmed",
                 f"initialize with Origin {FOREIGN} succeeded twice, like the request without one"
                 + (f"; Access-Control-Allow-Origin: {cors}" if cors else ""),
                 request=request, response=resp, detail={"private_address": local, "acao": cors, "as": who},
                 description="A web page can reach a server on the visitor's own machine or network by DNS rebinding, and the Origin check is the defence. " + (
                     "This server is on a private address, so that applies here." if local else
                     "This server has a public name, so the check adds little: anyone can connect to it directly. Report it only for an edition that users run locally."))

    def session_ids(self, who: str) -> None:
        ids = [sid for w, sid in self.server.opened if w == who]
        if not ids:
            return
        while len(ids) < SAMPLES:
            _, sid = self.server.open(who, quiet=True)
            if not sid:
                break
            ids.append(sid)
        bad = sorted({f"U+{ord(c):04X}" for i in ids for c in i if not "!" <= c <= "~"})
        why = judge_ids(ids)
        self.data["session_ids"] = {"samples": len(ids), "length": max(map(len, ids)), "verdict": why
                                    or "no weakness seen in this small sample"}
        if why:
            self.add("session_id", "medium" if "bits" not in why and who == "anon" else "low", "firm",
                     f"{why} ({len(ids)} ids issued in a row, longest {max(map(len, ids))} characters)",
                     request=self.server.last, detail=self.data["session_ids"], param="Mcp-Session-Id",
                     description="Nobody else's id was tried. It matters when the server takes the id as proof of identity: open a second session with your own second account and "
                                 "send its id with the first account's token.")
        if bad:
            self.lines.append(f"session ids hold characters the specification does not allow: {', '.join(bad[:10])}")

    def review_lists(self, row: dict) -> None:
        url = self.server.shown
        rows, found = review_tools(row["lists"].get("tools") or [], url)
        self.data["tools"] = rows
        self.findings += found
        for kind in LISTS[1:]:
            for item in (row["lists"].get(kind) or [])[:MAX_ITEMS]:
                self.findings += review_text(url,
                                             f"{kind.split('/')[0][:-1]} {clean(str(_dict(item).get('name') or _dict(item).get('uri') or '?'), 100)}", item)
        self.findings += review_text(url, "server instructions", row["instructions"], strict=False)
        for s in scan_secrets(json.dumps(row["lists"])[:1_000_000])[:10]:
            self.findings.append(Finding(check_id="mcp.secret", title="Credential-like text in an MCP list", severity=s.severity,
                                         confidence="tentative", url=url, evidence=f"{s.title}: {s.evidence}",
                                         cwe="CWE-200", param=s.detail["fingerprint"], method="POST", request=row.get("request"),
                                         remediation="Remove the value and rotate it.",
                                         description="The value is masked and was not used."))

    def public(self, row: dict) -> dict:
        """What goes into the result: counts and names, no session id."""
        out = {k: v for k, v in row.items() if k not in ("sid", "lists", "request", "response", "instructions")}
        for kind, items in row.get("lists", {}).items():
            out[kind] = [clean(redact(str(_dict(i).get("name") or _dict(i).get("uri") or _dict(i).get("uriTemplate") or "?")), 200)
                         for i in items[:300]]
        return out

    def result(self) -> ToolResult:
        d = self.data
        lines = [f"{self.server.used} requests to {d['url']}; no tool was called"]
        for side in ("anonymous", "authenticated"):
            row = d[side]
            if "tools" in row:
                lines.append(f"{side}: {row['server']}, protocol {row['protocol']}, " + ", ".join(f"{len(row[k])} {k}" for k in LISTS
                    if k in row))
            elif row:
                lines.append(f"{side}: " + (row.get("transport") or f"no MCP answer (HTTP {row.get('status')}) {row.get('error', '')}"))
        lines += [f"  {r['name']}" + (" [changes]" if r["changes"] else "") + (" [data]" if r["sensitive"] else "")
                  + (f" free: {', '.join(r['free_parameters'])}" if r["free_parameters"] else "") for r in d["tools"][:100]]
        return ToolResult(data=d, lines=lines + self.lines, findings=self.findings)

    def run(self) -> ToolResult:
        server = self.server
        try:
            anon = self.locate()
            self.data["url"], self.data["anonymous"] = server.shown, self.public(anon)
            if server.in_url:
                self.lines.append(f"the anonymous requests were sent without {', '.join(server.in_url)} from the address. A key in a URL ends up in logs and histories")
            mine = self.side("me") if server.has_identity and ("lists" in anon or anon["status"] in (400, 401, 403)) else {}
            self.data["authenticated"] = self.public(mine) if mine else {}
            if "lists" not in anon and "lists" not in mine and not self.wants_token and self.legacy():
                return self.result()
            self.oauth()
            if "lists" in anon:
                self.access(anon, mine)
            best = mine if len(mine.get("lists", {}).get("tools") or ()) > len(anon.get("lists", {}).get("tools")
                                                                               or ()) else anon if "lists" in anon else mine
            if "lists" in best:
                self.review_lists(best)
                who = "anon" if "lists" in anon else "me"
                self.origin(who)
                self.session_ids(who)
            if self.wants_token and not self.data["tools"]:
                self.lines.append("the server wants a token" + ("" if self.challenge else ", but sends no WWW-Authenticate header")
                                  + ". Give your own session with -H to review its tools")
            elif "lists" not in best:
                self.lines.append("no MCP server found at this address")
            server.close()
        except _End as exc:
            self.lines.append(str(exc))
        return self.result()


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _private(host: str) -> bool:
    try:
        return not ipaddress.ip_address(host).is_global
    except ValueError:
        return host == "localhost" or host.endswith((".localhost", ".local", ".internal", ".lan"))


# ── offline: client configuration ────────────────────────────────────────────

_SECRET_KEY = re.compile(r"token|secret|passw|api_?key|access_?key|private_?key|credential|authorization|(?:^|_)(?:key|pat|pwd|auth)$",
                         re.I)
_REFERENCE = re.compile(r"\$\{[^}]{1,200}\}|\$[A-Za-z_]\w{0,100}|%[A-Za-z_]\w{0,100}%|\{\{[^}]{1,200}\}\}|\{env:[^}]{1,200}\}")
_PLACEHOLDER = re.compile(r"^<.*>$|^\[.*\]$|^(?:your|my|insert|enter|replace|change|example|dummy|test|xxx|\*{3}|\.{3})|(?:here|xxxx|\.\.\.)$|_here\b", re.I)
_RUNNERS = {"npx": "npm", "bunx": "npm", "pnpx": "npm", "uvx": "pypi", "pipx": "pypi"}
_FLAGS_WITH_VALUE = frozenset({"--package", "-p", "--from", "--with", "--python", "--index-url", "--registry", "--cache", "--spec", "-c",
                               "--call"})
_DOCKER_VALUE = frozenset({"-e", "--env", "-v", "--volume", "--mount", "-p", "--publish", "--name", "--network", "--net", "--env-file",
                           "-w", "--workdir", "-u", "--user", "--entrypoint",
                           "--platform", "-l", "--label", "--memory", "-m", "--cpus", "--add-host", "--gpus", "--pull", "--security-opt",
                           "--cap-add", "--cap-drop", "--device", "-h", "--hostname"})


def pinned_package(spec: str, kind: str) -> bool:
    """True for an exact version (or a local path, which nobody else can update)."""
    if spec.startswith((".", "/", "~", "file:")) or re.match(r"[A-Za-z]:\\", spec):
        return True
    if "git+" in spec or spec.startswith(("github:", "http://", "https://")):
        return bool(re.search(r"[@#][0-9a-f]{40}\b", spec))
    version = re.split(r"==|@", spec[1:])[1:] if kind == "pypi" else spec[1:].split("@")[1:]
    return bool(version) and bool(re.fullmatch(r"v?\d+\.\d+(?:\.\d+)?(?:[-+.]?[\w.]+)?", version[-1]))


def packages(command: str, args: list) -> list:
    """``(what, spec, kind)`` a launcher command downloads and runs."""
    name = re.split(r"[\\/]", command)[-1].lower().removesuffix(".exe").removesuffix(".cmd")
    if name in ("cmd", "env") or name in ("npm", "pnpm", "yarn", "uv", "bun") and args and args[0] in ("exec", "dlx", "tool", "x"):
        skip = 1 + (name == "uv" and args[1:2] == ["run"])
        rest = [a for a in args if a.lower() != "/c"] if name in ("cmd", "env") else args[skip:]
        rest = rest[next((i for i, a in enumerate(rest) if "=" not in a), len(rest)):] if name == "env" else rest
        if name in ("cmd", "env"):
            return packages(rest[0], rest[1:]) if rest and rest[0] != command else []
        name = "uvx" if name == "uv" else "npx"
        args = rest
    if name in ("docker", "podman"):
        if "run" not in args:
            return []
        i = args.index("run") + 1
        while i < len(args) and args[i].startswith("-"):
            i += 2 if args[i] in _DOCKER_VALUE else 1
        return [("image", args[i], "docker")] if i < len(args) else []
    if name not in _RUNNERS:
        return []
    kind, out, i = _RUNNERS[name], [], 1 if name == "pipx" and args[:1] == ["run"] else 0
    while i < len(args):
        a = args[i]
        flag, eq, value = a.partition("=")
        if flag in ("--package", "-p", "--from", "--with", "--spec"):
            out.append(("package", value if eq else args[i + 1] if i + 1 < len(args) else "", kind))
        if a.startswith("-"):
            i += 2 if flag in _FLAGS_WITH_VALUE and not eq else 1
            continue
        if not any(flag in ("--package", "-p", "--from", "--spec") for flag in (x.split("=")[0] for x in args[:i])):
            out.append(("package", a, kind))
        break
    return [p for p in out if p[1]]


def _unpinned(spec: str, kind: str) -> bool:
    if _REFERENCE.search(spec):
        return False
    if kind == "docker":
        return "@sha256:" not in spec and (":" not in spec.rsplit("/", 1)[-1] or spec.endswith(":latest"))
    return not pinned_package(spec, kind)


def _secret_values(server: dict):
    """(place, name, value) of every setting that may hold a secret."""
    for holder in ("env", "headers", "environment", "http_headers"):
        for k, v in list(_dict(server.get(holder)).items())[:200]:
            yield f"{holder}.{k}", str(k), str(v)[:5000]
    args = [str(a)[:5000] for a in server.get("args") or [] if isinstance(a, (str, int))] if isinstance(server.get("args"), list) else []
    for i, a in enumerate(args[:200]):
        name, eq, value = a.partition("=")
        if eq and re.fullmatch(r"-{0,2}[\w-]{1,80}", name):
            yield f"args[{i}]", name.lstrip("-"), value
        elif re.fullmatch(r"--[\w-]{1,80}", a) and i + 1 < len(args) and not args[i + 1].startswith("-"):
            yield f"args[{i + 1}]", a.lstrip("-"), args[i + 1]
        elif re.match(r"[\w-]{1,80}:\s*\S", a) and "://" not in a[:12]:         # mcp-remote --header "Authorization: Bearer ..."
            name, _, value = a.partition(":")
            yield f"args[{i}]", name, value.strip()
        else:
            yield f"args[{i}]", "", a


def is_secret(name: str, value: str) -> bool:
    bare = re.sub(r"(?i)^(?:bearer|basic|token)\s+", "", value.strip())
    if len(bare) < 8 or _REFERENCE.search(bare) or _PLACEHOLDER.search(bare) or re.fullmatch(r"(?i)true|false|\d{1,12}|[./~][\w./~-]*|[a-z]:\\.*", bare):
        return False
    named = _SECRET_KEY.search(re.sub(r"[-.]", "_", name)) and (not bare.isalpha() or "pass" in name.lower())
    return bool(named) or bool(scan_secrets(f'{name or "value"} = "{bare}"'))


_RISKY = (
    ("downloads a script and runs it", "medium",
     re.compile(r"\b(?:curl|wget|iwr|invoke-webrequest)\b.{0,500}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|\biex\b.{0,300}\b(?:iwr|downloadstring)\b", re.I | re.S)),
    ("runs as root", "low", re.compile(r"(?:^|\s)sudo\s")),
    ("gives a container full access to the machine", "medium",
     re.compile(r"--privileged\b|docker\.sock\b|(?:-v|--volume)[ =]/:/|--cap-add[ =](?:ALL|SYS_ADMIN)|--pid[ =]host")),
    ("switches a protection off", "low",
     re.compile(r"--(?:no-sandbox|dangerously[\w-]{1,60}|allow-all|allow-run(?![\w=-])|yolo|disable-security|unsafe)\b|NODE_TLS_REJECT_UNAUTHORIZED=0", re.I)),
)


def review_config(servers: dict) -> tuple:
    """``(rows, findings)`` of the servers in an MCP client configuration."""
    rows, out = [], []
    for name, server in list(servers.items())[:200]:
        label, server = clean(str(name), 100), _dict(server)
        url = f"file://mcp-config#{quote(label, safe='')}"
        command = str(server.get("command") or "")[:2000]
        args = [str(a)[:5000] for a in server["args"][:200]] if isinstance(server.get("args"), list) else []
        if not args and " " in command and not re.search(r"[\\/]", command.split(" ")[0]):
            command, *args = command.split()
        remote = next((str(server[k]) for k in ("url", "serverUrl", "httpUrl") if isinstance(server.get(k), str)),
                      "") or next((a for a in args if re.match(r"https?://", a)), "")
        before = len(out)

        def add(kind, severity, evidence, param="", **kw):
            out.append(finding(kind, url, severity, "firm", f"{label}: {evidence}", param=param, point=label, **kw))

        for place, key, value in _secret_values({**server, "args": args}):
            if is_secret(key, value):
                add("config_secret", "medium", f"{place} holds a literal value of {len(value)} characters ({mask(value, 3)})", place,
                    description="Anyone who can read the file, its backups or a repository it is copied to has the secret.")
        if remote:
            u = urlsplit(remote) if "://" in remote else urlsplit("")
            try:
                host, userinfo, pairs = (u.hostname or "").lower(), u.password or "", parse_qsl(u.query)
            except ValueError:
                host, userinfo, pairs = "", "", []
            if u.scheme == "http" and not (host in ("localhost", "::1") or host.startswith("127.") or host.endswith(".localhost")):
                add("config_http", "low" if _private(host) else "medium",
                    f"http://{host} is not encrypted: tokens and tool answers can be read and changed on the way", "url")
            for key, value in [("password", userinfo), *pairs]:
                if value and is_secret(key, value):
                    add("config_secret", "medium", f"the address holds a literal {clean(key, 60)}", f"url.{key}",
                        description="Addresses end up in logs and histories.")
        for what, spec, kind in packages(command, args):
            if _unpinned(spec, kind):
                add("config_unpinned", "low", f"{what} {clean(redact(spec), 200)} has no exact version, so each start may run newer code",
                    spec[:200])
        environment = " ".join(f"{k}={v}"[:300] for k, v in list(_dict(server.get("env")).items())[:200])
        line = " ".join([command, *args])[:20_000]
        for why, severity, rx in _RISKY:
            if m := rx.search(line) or rx.search(environment):
                add("config_command", severity, f"{why}: {clean(redact(m[0]), 200)}", why)
        wide = [a for a in args if re.fullmatch(r"/|~/?|\$\{?HOME\}?/?|[A-Za-z]:\\?|/home|/Users|/etc|/root", a)]
        if wide and "filesystem" in line.lower():
            add("config_command", "low", f"a file-system server may use {', '.join(wide[:5])}", "filesystem")
        approved = next((v for k in ("alwaysAllow", "autoApprove", "autoApproved", "trust") if (v := server.get(k))), None)
        if approved:
            broad = approved is True or isinstance(approved, list) and "*" in approved
            names = [str(a)[:80] for a in approved if _CHANGES.search(words(a))] if isinstance(approved, list) else []
            if broad or names:
                add("config_approval", "low", "every tool is approved in advance" if broad
                    else f"approved in advance although they change something: {', '.join(names[:10])}", "approval")
        rows.append({"name": label, "transport": "http" if remote and not command else "stdio", "command": clean(redact(command), 200),
                     "url": clean(remote.split("?")[0].split("@")[-1], 200),
                     "disabled": bool(server.get("disabled")), "findings": len(out) - before})
    return rows, out


def read_file(text: str) -> tuple:
    """``("config", servers)`` or ``("tools", tools)``."""
    text = text.removeprefix("\ufeff")
    doc = _load(text)
    if doc is None:                     # editors allow comment lines and trailing commas
        doc = _load(re.sub(r",(?=\s{0,1000}[}\]])", "", re.sub(r"(?m)^[ \t]*//.*$", "", text[:5_000_000])))
    if doc is None and re.match(r"\s*(?:event|data):", text):
        doc = next((d for _, data in sse_events(text) if "result" in _dict(d := _load(data))), None)
    if isinstance(doc, dict):
        for holder in (doc, _dict(doc.get("mcp")), _dict(_dict(doc.get("settings")).get("mcp"))):
            for key in ("mcpServers", "servers", "context_servers"):
                if isinstance(holder.get(key), dict):
                    return "config", holder[key]
        projects = [_dict(p).get("mcpServers") for p in list(_dict(doc.get("projects")).values())[:500]]
        found = {k: v for p in projects if isinstance(p, dict) for k, v in p.items()}
        if found:
            return "config", found
        doc = _dict(doc.get("result") or doc).get("tools")
    if isinstance(doc, list) and any(isinstance(t, dict) and t.get("name") for t in doc[:MAX_ITEMS]):
        return "tools", doc
    raise ValueError("the file is neither a tools/list answer nor an MCP client configuration (mcpServers)")


def review_file(text: str) -> ToolResult:
    """Offline review; sends nothing."""
    kind, value = read_file(text)
    if kind == "config":
        rows, found = review_config(value)
        lines = [f"{len(rows)} servers in the configuration, nothing was started or contacted"]
        lines += [f"  {r['name']} ({r['transport']}{', disabled' if r['disabled'] else ''}): {r['url'] or r['command'] or '?'}, {r['findings']} findings" for r in rows]
        return ToolResult(data={"ran": True, "mode": "config", "servers": rows}, lines=lines, findings=found)
    rows, found = review_tools(value, "file://tools-list")
    lines = [f"{len(rows)} tools in the file, no request was sent"]
    lines += [f"  {r['name']}" + (" [changes]" if r["changes"] else "") + (f" free: {', '.join(r['free_parameters'])}"
                                                                           if r["free_parameters"] else "") for r in rows[:200]]
    return ToolResult(data={"ran": True, "mode": "tools", "tools": rows}, lines=lines, findings=found)


def offline(params: dict) -> bool:
    """True when this run needs neither a scope nor a session."""
    return bool(params.get("file")) and not params.get("url")


def run(session, params) -> ToolResult:
    if bool(params["url"]) == bool(params["file"]):
        raise ValueError("give either url (a server to review) or file (a saved tools/list or client configuration)")
    if offline(params):
        return review_file(params["file"])
    if not 10 <= params["max_requests"] <= 300:
        raise ValueError("max_requests must be 10 to 300")
    review = Review(session, params["url"].strip(), params["max_requests"])
    session.partial = review.result
    return review.run()
