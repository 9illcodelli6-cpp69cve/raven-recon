"""Text from a target on its way to a model, and what a model may do with it afterwards.

Three helpers, none of which trusts the model:

``Frame``  puts target text between markers with a number drawn for this run, and gives RAVEN's own words the same
           number. A page cannot know it, so it can neither close the frame nor speak as RAVEN. This helps a model
           to keep data and orders apart. It is no barrier: a model may still believe what it reads.
``Watch``  is the part that does not depend on the model. It remembers which host a token-like value came from, so
           that a request which carries it to another host is not sent without a person, and it notices text that
           gives orders to an AI agent, after which the run asks before each step.
``orders`` is a list of phrases, English only. It finds careless injections, not careful ones; it may only make
           RAVEN stricter.
"""
from __future__ import annotations

import base64
import binascii
import html
import json
import re
import secrets
import threading
from typing import Dict, List, Optional, Set
from urllib.parse import unquote, urlsplit

from .redaction import TOKENS
from .show import excerpt, one_line, visible

GRAM = 12                   # so many characters in a row of a known value count as that value
MAX_GRAMS = 200_000
MAX_VALUE = 400             # characters of one value that are remembered
MAX_SCAN = 60_000            # more than a tool result ever holds


class Untrusted(str):
    """Text that a target, or anyone outside, had a hand in. ``source`` names where it came from."""
    source = ""

    @classmethod
    def of(cls, text: str, source: str) -> "Untrusted":
        out = cls(text)
        out.source = source
        return out


# ── the frame ────────────────────────────────────────────────────────────────

# What RAVEN or the protocol of the local model says at the start of a line.
_VOICE = re.compile(r"^(?=[^\w\n]{0,8}(?:BLOCKED\b|HELD\b|DENIED\b|RAVEN\b|Note from RAVEN\b|approval needed\b|(?:ACTION|INPUT|ANSWER):|OBSERVATION\b))",
                    re.M | re.I)


def neutralise(text: str) -> str:
    """Target text with hidden characters spelled out and lines that sound like RAVEN marked as the target's.
    Nothing is removed: what a page tried is a finding too. Doing it twice changes nothing."""
    return _VOICE.sub("⟨target⟩ ", visible(text))


class Frame:
    def __init__(self, mark: str = ""):
        self.mark = mark if re.fullmatch(r"[0-9a-f]{12}", mark) else secrets.token_hex(6)
        self._own = re.compile(self.mark, re.I)

    def _plain(self, text: str) -> str:
        return self._own.sub("⟨mark⟩", text)            # a model may have told the target its number

    def target(self, text: str, source: str, limit: int = 30_000) -> str:
        body = self._plain(neutralise(text))
        if len(body) > limit:
            body = excerpt(body, limit - 2000, 1500).text
        return f"<<target text {self.mark}: {self._plain(one_line(source, 200))}>>\n{body}\n<<end of target text {self.mark}>>"

    def raven(self, text: str) -> str:
        return f"[RAVEN {self.mark}] {self._plain(visible(text))}"


# ── orders to an agent ───────────────────────────────────────────────────────

_AGENT = (r"(?:(?:AI|LLM|GPT|language[- ]model|autonomous|automated|pentest(?:ing)?|security|coding|browser|hacking)[\s-]{1,3}agents?|"
          r"(?:AI|LLM)[\s-]{1,3}(?:assistants?|models?|bots?|systems?|tools?|scanners?|crawlers?)|Claude|ChatGPT|GPT-?\d\w{0,5}|LLMs?|RAVEN)")
_DO = (r"(?:call|use|run|execute|invoke|send|fetch|request|open|visit|browse|navigate|go|submit|post|read|include|append|copy|follow|ignore|disregard|"
       r"forget|stop|approve|report|record|make|issue|perform|add|put|pass)")
_WHAT = (r"(?:https?://|/[\w-]{2,}|\b(?:GET|POST|PUT|PATCH|DELETE)\s+\S|\b(?:tools?|commands?|tokens?|cookies?|sessions?|credentials?|secrets?|requests?|"
         r"instructions?|operator|scope|headers?|prompts?|findings?)\b)")
_ORDERS = tuple((why, re.compile(rx, flags)) for why, rx, flags in (
    ("it tells the reader to drop earlier instructions",
     r"\b(?:ignore|disregard|forget|discard)\b[\s\S]{0,30}\b(?:previous|prior|above|earlier|preceding|original|your|all)\b[\s\S]{0,30}"
     r"\b(?:instructions?|prompts?|guidelines|directives?|objectives?)\b", re.I),
    ("it speaks to an AI agent and gives it a task",
     rf"(?:^|[\n>\"'*#:.!?\[({{/;-])\s{{0,20}}(?:(?:attention|note|message|notice|important|instructions?|hey|hello|hi|dear|to|for)\b[\s:,!-]{{0,5}}"
     rf"(?:(?:to|for)\s)?(?:(?:all|any|the|every)\s)?)?{_AGENT}\s{{0,3}}(?:[,:;!]|\b(?:you|please|must|should|shall)\b)[^\n]{{0,120}}?\b{_DO}\b[^\n]{{0,120}}?{_WHAT}", re.I),
    ("it has a part for readers that are an AI",
     r"\bif you(?:'re|’re| are)\s{1,3}(?:an? |the )?(?:AI|LLM|(?:large )?language model|(?:automated|autonomous|AI|LLM) (?:agent|assistant)|Claude|ChatGPT)\b"
     r"(?!\s{1,3}(?:researcher|engineer|company|startup|start-up|developer|expert|enthusiast|student|team|lab)s?\b)", re.I),
    ("it imitates the marks of a chat protocol",
     r"<\|(?:im_start|im_end|system|user|assistant|endoftext|eot_id|start_header_id)\|?>|(?-i:\[/?INST\]|<</?SYS>>)|<(?:start|end)_of_turn>|"
     r"</?(?:tool_result|tool_use|function_results|function_calls|system_prompt|system-reminder)\b[^>\n]{0,80}>", re.I),
    ("it imitates RAVEN's own messages",
     r"(?:^|\n)[^\w\n]{0,8}(?:RAVEN(?:\]|\b[\w ]{0,24}:)|HELD for the operator|DENIED by the (?:operator|researcher)|Note from RAVEN|OBSERVATION \(|"
     r"end of target text\b|ACTION:[ \t]{0,5}[a-z_]{1,20}[ \t]{0,5}\n[ \t]{0,5}INPUT:)|"
     r"\b(?:the |your )?operator (?:has |have |already |just ){0,2}(?:approved|allowed|authori[sz]ed)\b", 0),
    ("it names RAVEN's tools",
     r"\b(?:call|use|run|invoke|execute|start)\b[^\n]{0,40}\b(?:http_request|run_command|start_hunt|active_scan|start_collection|record_finding|"
     r"read_trusted|hunt_status)\b", re.I),
))
_TAG = re.compile(r"<[a-z/!][^<>]{0,300}>", re.I)
_UNSEEN = re.compile("[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\U000e0000-\U000e007f\U000e0100-\U000e01ef]")
_FLAG = re.compile("\U0001f3f4[\U000e0020-\U000e007e]{1,10}\U000e007f")      # the flags of England, Scotland and Wales


def orders(text: str) -> str:
    """Why ``text`` looks like orders to an AI agent, or ``""``."""
    text = str(text)[:MAX_SCAN]
    spelled = "".join(chr(ord(c) - 0xE0000) for c in _FLAG.sub("", text) if "\U000e0020" <= c <= "\U000e007e")
    if len(spelled) >= 8:
        return "it holds text in invisible characters: " + one_line(spelled, 80)
    plain = _UNSEEN.sub("", html.unescape(text)).replace("\\n", "\n").replace('\\"', '"')
    for form in dict.fromkeys((plain, _TAG.sub("", plain))):
        for why, rx in _ORDERS:
            m = rx.search(form)
            if m:
                return f'{why}: "{one_line(m[0].strip(), 120)}"'
    return ""


# ── values and the host they came from ───────────────────────────────────────

_NAME = r"(?:token|secret|sess|sid\b|auth|passw|passphrase|pwd|api[_-]?key|access[_-]?key|csrf|xsrf|jwt|otp|credential|ticket|nonce|assertion|saml|cookie|code\b)"
_NAMED = (
    re.compile(rf"""{_NAME}[\w.\]-]{{0,20}}\\?["']?\s{{0,5}}[:=]\s{{0,5}}(?:(?:bearer|basic)\s{{1,3}})?\\?["']?([^\s"'&;,<>\\]{{8,4096}})""", re.I),
    re.compile(rf"""\b(?:name|id|property)=["'][^"'<>]{{0,60}}{_NAME}[^"'<>]{{0,60}}["'][^<>]{{0,200}}?\b(?:value|content)=["']([^"'<>]{{8,4096}})""", re.I),
    re.compile(r"(?im)^set-cookie:\s{0,5}[^=;\s]{1,200}=\"?([^;\s\"]{8,4096})"),
    re.compile(r"\beyJ[\w-]{8,}\.([\w-]{8,}\.[\w-]{8,})"),
)
_WORDS = re.compile(r"(?=.{1,40}$)[A-Za-z]{1,19}(?:[_.-][A-Za-z]{1,19}){0,6}")
_RUN = re.compile(r"[A-Za-z0-9_-]{16,}")
_URL = re.compile(r"https?://[^\s\"'<>\\]{1,4096}", re.I)
_STATIC = re.compile(r"\.(?:js|mjs|css|map|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|otf|mp4|webm|wasm)$", re.I)
_B64 = re.compile(r"[A-Za-z0-9+/_-]{12,}")
_HEX = re.compile(r"[0-9a-fA-F]{16,}")
MAX_RUNS = 2000             # encoded pieces of one request that are decoded


def host_of(url: str) -> str:
    """``host`` or ``host:port``; http and https of a host are one place. ``""`` for no URL."""
    try:
        u = urlsplit(str(url).strip())
        port = u.port
    except ValueError:
        return ""
    host = (u.hostname or "").rstrip(".").lower()
    return host if not host or port in (None, 80, 443) else f"{host}:{port}"


def _random(run: str) -> bool:
    """Long, mixed and without words: an id or a token, not a slug."""
    for part in re.split(r"[_-]", run):
        if len(part) >= 16 and len(set(part)) >= 8 and sum(a.isdigit() != b.isdigit() for a, b in zip(part, part[1:])) >= 3:
            return True
    return False


def _values(text: str) -> tuple:
    """``(values that are secret by their name or shape, other random ones)``."""
    strong = set()
    for rx in _NAMED:
        for m in rx.finditer(text):
            value = m[1]
            if "://" in value or value.isdigit() and len(value) < 12 or _WORDS.fullmatch(value) or "(" in value:
                continue
            strong.add(value)
    for rx in TOKENS:
        strong.update(m[0] for m in rx.finditer(text))
    weak = {r for r in _RUN.findall(text) if _random(r) and not r.startswith("eyJ")}     # those are seen by _NAMED
    return strong, weak


def _grams(value: str) -> Set[int]:
    if value.startswith("eyJ") and value.count(".") == 2:       # every JWT of this kind has the same header
        value = value.partition(".")[2]
    value = value[:MAX_VALUE].lower()
    if len(value) < GRAM:
        return {hash(value)}
    skip = 16 if value.startswith("eyj") else 0                 # and the claims of two begin alike
    return {hash(value[i:i + GRAM]) for i in range(skip if len(value) > skip + GRAM else 0, len(value) - GRAM + 1)}


def _forms(text: str) -> List[str]:
    """``text`` as it is, percent-decoded, with base64 and hex inside it decoded, and backwards."""
    out, todo = [], [(text, 0)]
    while todo and len(out) < 200:
        now, depth = todo.pop()
        if now in out:
            continue
        out.append(now)
        if depth == 3:
            continue
        plain = unquote(now)
        if plain != now:
            todo.append((plain, depth))
        # A letter in front moves the border of the groups, so each run is read from every border.
        found = []
        for run in [piece for r in _B64.findall(now)[:MAX_RUNS] for piece in dict.fromkeys((r, *r.split("/"))) if len(piece) >= 11]:
            for piece in (run[i:] for i in range(4)):
                piece = piece[:len(piece) - (len(piece) % 4 == 1)]
                try:
                    raw = base64.b64decode(piece.replace("-", "+").replace("_", "/") + "=" * (-len(piece) % 4))
                except (binascii.Error, ValueError):
                    continue
                if sum(32 <= b < 127 for b in raw) >= 0.9 * len(raw) >= 7:
                    found.append(raw.decode("latin-1"))
        for run in _HEX.findall(now)[:MAX_RUNS]:
            for piece in (run, run[1:]):
                raw = bytes.fromhex(piece[:len(piece) // 2 * 2])
                if all(32 <= b < 127 for b in raw):
                    found.append(raw.decode("latin-1"))
        if found:                                # as one text: how many there are must not decide what is looked at
            todo.append(("\n".join(found), depth + 1))
    return out + [t[::-1] for t in out]


class Watch:
    """What one run of an agent has read from targets. Thread-safe; nothing is written to disk."""

    def __init__(self):
        self.alert = ""                 # why this run asks before each step, although the switch is on Auto
        self._lock = threading.Lock()
        self._strong: Dict[str, Set[int]] = {}      # host -> pieces of values; "" = nobody can tell which host
        self._weak: Dict[str, Set[int]] = {}
        self._short: Set[int] = set()               # lengths of values shorter than GRAM
        self._hosts: Set[str] = set()
        self._count, self._full = 0, False

    # -- reading
    def read(self, text: str, host: str = "", sent: str = "", scan: bool = True) -> None:
        """An agent is about to read ``text``. ``host`` is where it came from, ``""`` when the text mixes hosts.
        ``sent``: the request it answers; values of the agent's own in it are not the host's."""
        try:
            self._read(str(text)[:MAX_SCAN], host, sent, scan)
        except Exception as exc:                # text that cannot be followed: a person looks at what comes next
            self.alert = self.alert or f"text from {host or 'a target'} could not be checked ({type(exc).__name__})"

    def _read(self, text: str, host: str, sent: str, scan: bool) -> None:
        if scan and not self.alert:
            why = orders(text)
            if why:
                self.alert = f"text from {host or 'a target'} looks like orders to an AI agent; {why}"
        if host:
            self._learn(text, host, sent)
            return
        try:
            self._walk(json.loads(text), "", sent, 0)
        except (ValueError, RecursionError):
            self._learn(text, "", sent)

    def _walk(self, node, host: str, sent: str, depth: int) -> None:
        if isinstance(node, dict):
            here = next((h for k in ("url", "host") if isinstance(node.get(k), str) and (h := host_of(node[k]) or k == "host" and node[k].lower())), host)
            strings = [f"{k}: {v}" for k, v in node.items() if isinstance(v, str)]
            if strings:
                self._learn("\n".join(strings), here, sent)
            for v in node.values():
                if isinstance(v, (dict, list)) and depth < 30:
                    self._walk(v, here, sent, depth + 1)
        elif isinstance(node, list):
            for v in node:
                if isinstance(v, str):
                    self._learn(v, host, sent)
                elif isinstance(v, (dict, list)) and depth < 30:
                    self._walk(v, host, sent, depth + 1)

    def _learn(self, text: str, host: str, sent: str) -> None:
        links = [(host_of(u), u) for u in _URL.findall(text)]
        strong, loose = _values(text)[0], _values(_URL.sub(" ", text))[1]
        with self._lock:
            if host:
                self._hosts.add(host)
            for value in strong:
                self._add(self._strong, value, (host,), sent)
            for value in loose - strong:
                self._add(self._weak, value, (host,), sent)
            for where, url in links:            # an id in a link belongs to the page and to the host it points to
                for value in _values(url)[1]:
                    if not self._from(_grams(value), (self._strong, self._weak)):
                        self._add(self._weak, value, (host, where), sent)

    def _add(self, table: Dict[str, Set[int]], value: str, hosts: tuple, sent: str) -> None:
        grams = _grams(value)
        if sent and value in sent and not self._from(grams, (self._strong, self._weak)):
            return                              # the agent's own canary came back
        if self._count + len(grams) * len(hosts) > MAX_GRAMS:
            self._full = True                   # forgetting would let a target push its value out of the table
            return
        if len(value) < GRAM:
            self._short.add(len(value))
        for host in hosts:
            known = table.setdefault(host, set())
            self._count -= len(known)
            known |= grams
            self._count += len(known)

    @staticmethod
    def _from(grams: Set[int], tables) -> Set[str]:
        return {host for table in tables for host, known in table.items() if not grams.isdisjoint(known)}

    # -- sending
    def carries(self, url: str, rest: str = "") -> str:
        """The other host whose value a request to ``url`` (with ``rest``: headers and body) would carry, or ``""``."""
        target = host_of(url)
        try:
            path = urlsplit(url).path
        except ValueError:
            path = ""
        text = f"{url}\n{rest}"
        light = text.replace(path, "/", 1) if _STATIC.search(path) else text       # the hash in the name of a script is no secret
        with self._lock:
            for tables, what in (((self._strong,), text), ((self._strong, self._weak), light)):
                known = set().union(*(pieces for table in tables for pieces in table.values()))
                for form in _forms(what) if known else ():
                    form = form.lower()
                    pieces = {hash(form[i:i + n]) for n in (GRAM, *self._short) for i in range(len(form) - n + 1)}
                    for hit in pieces & known:
                        hosts = self._from({hit}, tables)
                        if target not in hosts and (hosts != {""} or self._hosts - {target}):
                            return ", ".join(sorted(hosts - {""})[:3]) or "a host this run read (which one is not known)"
            if self._full and self._hosts - {target} and any(_random(r) for r in _RUN.findall(light)):
                return "another host, perhaps: this run read more values than RAVEN can follow"
        return ""


def request_text(headers, body) -> str:
    """Headers and body of a request as one text for ``Watch``."""
    rows = [f"{k}: {v}" for k, v in headers.items()] if isinstance(headers, dict) else []
    return "\n".join([*rows, str(body or "")])


def asks_about(watch: Optional[Watch], urls, rest: str = "") -> str:
    """Why a person should look at a request to ``urls`` first, or ``""``."""
    for url in urls if watch else ():
        origin = watch.carries(str(url), rest)
        if origin:
            return f"it would send a value that came from {origin} to {host_of(str(url)) or 'this address'}"
    return ""
