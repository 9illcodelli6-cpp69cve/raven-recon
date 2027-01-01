"""Keeps the operator's credentials out of everything that is written.

``Vault`` recognises a credential by where it stands (cookies, credential headers, secret-named
fields of URLs, forms, JSON, HTML) or by its shape (JWT), remembers it in memory, and replaces it
wherever it turns up again with ``RAVEN.masked.<name>.<8 hex>``. The digits are an HMAC under a key
of this run, so equal placeholders still show "the same session" while the file tells nobody the
value. Values, key and hosts are gone when the run ends.

Text is handled as latin-1, so every byte survives the round trip. A secret that the *target* leaks
about itself (an API key in a script) is evidence, not the operator's credential: scripts are only
searched for values already known.
"""
from __future__ import annotations

import base64
import binascii
import contextlib
import functools
import hmac
import json
import re
import secrets
import threading
from collections import OrderedDict
from urllib.parse import quote, unquote_plus

from ..active.http import is_credential

MAX_KNOWN = 400                         # remembered values of the browser, and as many of answers; the least recently seen go first
_MASK = re.compile(r"RAVEN\.masked\.[a-z0-9_-]{1,32}\.[0-9a-f]{8}")
_STRONG = re.compile(r"passw|passwd|passphrase|(?<![a-z])(?:pwd|pass|jwt|sid|sso|otp|mfa|totp|auth|session)(?![a-z])|secret|token|"
                     r"credential|api[-_]?key|private[-_]?key|access[-_]?key|sess(?:ion)?[-_]?(?:id|key)|csrf|xsrf|bearer|"
                     r"authorization|samlre|assertion|signature|cookie", re.I)
_HINTS = ("pass", "pwd", "jwt", "sid", "sso", "otp", "mfa", "auth", "sess", "secret", "token", "credential", "key", "csrf", "xsrf", "bearer",
          "samlre", "assertion", "sig", "cookie", "code", "pin", "ticket", "hmac")      # no secret name without one of these
_CURSOR = re.compile(r"(?:page|next|prev|previous|continuation|sync)[-_]?token$|token[-_]?(?:type|count|limit|s)$|expire|max[-_]?tokens", re.I)
_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I)
_JWT = re.compile(r"(?<![A-Za-z0-9_.-])eyJ[A-Za-z0-9_-]{8,8192}\.[A-Za-z0-9_-]{4,8192}\.[A-Za-z0-9_-]{0,8192}")
# name: "value" in JSON, scripts and JSON inside a string. Anchored, so a long word is tried once.
_ASSIGN = re.compile(r"""(?<![\w.$-])([\w.$-]{1,64})(\\?["']?\s{0,4}[:=]\s{0,4}\\?)(?:"((?:[^"\\\r\n]|\\[^"\r\n]){1,8192})|'((?:[^'\\\r\n]|\\.){1,8192}))""")
# The same with a quote inside the value ("password": "a\\"b").
_QUOTED = re.compile(r"""(?<![\w.$-])([\w.$-]{1,64})(["']?\s{0,4}[:=]\s{0,4})"((?:[^"\\\r\n]|\\[^\r\n]){1,8192})""")
_NUMBER = re.compile(r"""(?<![\w.$-])([\w.$-]{1,64})("\s{0,4}:\s{0,4})(\d{4,32})(?![\w.])""")
_HOLDER = re.compile(r'"([\w.$-]{1,64})"\s{0,4}:\s{0,4}[\[{]')
_TAG = re.compile(r"<(?:input|meta)\b[^<>]{1,10000}>", re.I)
_ATTR = re.compile(r"""\b(name|id|property|value|content|type)\s{0,4}=\s{0,4}(?:"([^"]{0,8192})"|'([^']{0,8192})'|([^\s"'>]{1,8192}))""", re.I)
_ELEMENT = re.compile(r"<((?:[\w-]{1,40}:)?[\w.-]{1,64})((?:\s[^<>]{0,1000})?>(?:<!\[CDATA\[)?)([^<>]{1,8192}?)(?=(?:\]\]>)?</)")     # <Password>x</Password>
_PART = re.compile(r"(?i)content-disposition:")
_PART_NAME = re.compile(r"""\bname=(?:"([^"\r\n]{1,200})"|([^\s;"]{1,200}))""")
_BREAK = re.compile(r"""[\r\n]|,(?=")|>(?=<)""")     # never inside a quoted value
SLICE = 32 * 1024                      # one regex call holds Python's lock: long texts go in slices, so browsing is not held up
_URL_HEADERS = frozenset({"referer", "location", "content-location", "origin", "link", "refresh", "x-original-url"})


@functools.lru_cache(maxsize=8192)
def _kind(name: str) -> str:
    """"strong", "code" or "key" for a name that can stand for a credential, else ""."""
    if _CURSOR.search(name):
        return ""
    if _STRONG.search(re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)):
        return "strong"
    low = name.lower()
    if low in ("code", "pin", "pincode", "verificationcode", "verification_code"):
        return "code"
    return "key" if low in ("key", "sig", "ticket", "hmac") else ""


def secret_name(name: str, value: str) -> bool:
    """True when ``value`` under ``name`` is a credential. Words that are also ordinary (code, pin,
    key) need a value that looks like one."""
    kind = _kind(name[:200])
    if kind in ("", "strong"):
        return bool(kind)
    return kind == "code" and bool(re.fullmatch(r"\d{4,8}", value)) or len(value) >= 16 and _random(value)


def _random(value: str) -> bool:
    return not _UUID.fullmatch(value) and bool(re.search(r"\d", value)) and bool(re.search(r"[A-Za-z]", value)) and " " not in value


class Vault:
    def __init__(self):
        self._key = secrets.token_bytes(32)
        # value -> (placeholder, hosts it was seen with). Two tables: an answer full of "tokens" must not push out the operator's.
        self._sent: OrderedDict = OrderedDict()
        self._seen: OrderedDict = OrderedDict()
        self._new: OrderedDict = OrderedDict()
        self._sending = False
        self._lock = threading.RLock()

    # -- values
    def digest(self, sha256_hex: str) -> str:
        """Keyed form of a body hash: the plain one would let a short password be guessed."""
        return "keyed:" + hmac.new(self._key, sha256_hex.encode(), "sha256").hexdigest()

    def learn(self, name: str, value: str, host: str) -> str:
        """Placeholder for ``value``, which is remembered if it is long enough to be found elsewhere safely."""
        if not value or _MASK.fullmatch(value):
            return value
        with self._lock:
            if self._sending and value in self._seen:
                self._sent[value] = self._seen.pop(value)
            table = self._sent if self._sending or value in self._sent else self._seen
            if value in table:
                table[value][1].add(host)
                table.move_to_end(value)
                return table[value][0]
            label = re.sub(r"[^a-z0-9_-]+", "-", name.lower()).strip("-")[:32] or "value"
            plain = unquote_plus(value, "latin-1")
            mark = f"RAVEN.masked.{label}." + hmac.new(self._key, plain.encode("latin-1", "replace"), "sha256").hexdigest()[:8]
            for form in {value, plain, quote(plain, safe=""), json.dumps(plain)[1:-1]} if len(value) >= 8 else ():
                if len(form) >= 8 and form not in self._sent and form not in table:
                    table[form] = (mark, {host})
                    self._new[form] = None
            while len(table) > MAX_KNOWN:
                self._new.pop(table.popitem(last=False)[0], None)      # nothing could be replaced by it any more
            return mark

    @contextlib.contextmanager
    def sent(self, yes: bool = True):
        """What is masked inside was sent by the browser. For the one thread that writes."""
        self._sending = yes
        try:
            yield
        finally:
            self._sending = False

    def news(self) -> list:
        """Values learned since the last call: older records may still hold them."""
        with self._lock:
            out, self._new = list(self._new), OrderedDict()
            return out

    def _known(self) -> list:
        return [*self._sent.items(), *self._seen.items()]

    def foreign(self, text: str, host: str) -> bool:
        """True when ``text`` holds a credential that was never seen with ``host``."""
        with self._lock:
            return any(value in text and host not in hosts for value, (_, hosts) in self._known())

    def known(self, text: str) -> str:
        with self._lock:
            found = [(value, mark) for value, (mark, _) in self._known() if value in text]
        for value, mark in sorted(found, key=lambda item: -len(item[0])):
            text = text.replace(value, mark)
        return text

    def _field(self, name: str, value: str, host: str) -> str:
        """The value to store for a named field."""
        return self.learn(name, value, host) if value and secret_name(name, value) else value

    # -- places
    def url(self, url: str, host: str) -> str:
        base, mark, rest = url.partition("?")
        base, sharp, fragment = base.partition("#") if "#" in base else (base, "", "")
        if not sharp:
            rest, sharp, fragment = rest.partition("#")
        found = re.match(r"([a-z][a-z0-9+.-]{0,20}://)([^/@\s]{1,500})@", base, re.I)
        if found:
            base = found[1] + self.learn("userinfo", found[2], host) + "@" + base[found.end():]
        return self._jwts(base, host) + mark + self._pairs(rest, host) + sharp + (
            self._pairs(fragment, host) if "=" in fragment else fragment)

    def _pairs(self, text: str, host: str) -> str:
        out = []
        for part in text.split("&"):
            name, eq, value = part.partition("=")
            if value:
                plain = unquote_plus(name, "latin-1")
                masked = self._field(plain.rpartition("?")[2], value, host)
                if masked == value and re.match(r"https?(?::|%3a)", value, re.I):      # an address inside the address
                    inner = unquote_plus(value, "latin-1")
                    cleaned = self.url(inner, host) if "=" in inner and len(inner) < len(text) else inner
                    masked = quote(cleaned, safe="") if cleaned != inner else value
                value = self._jwts(masked, host)
            out.append(name + eq + value)
        return "&".join(out)

    def _jwts(self, text: str, host: str) -> str:
        return _JWT.sub(lambda m: self.learn("jwt", m[0], host), text) if "eyJ" in text else text

    def headers(self, pairs, host: str, *, answer: bool) -> list:
        out = []
        for name, value in pairs:
            low = name.lower()
            if low == "cookie":
                value = "; ".join(self._cookie(c.strip(), host) for c in value.split(";"))
            elif low == "set-cookie":
                first, semi, rest = value.partition(";")
                value = self._cookie(first.strip(), host) + semi + rest
            elif low in ("authorization", "proxy-authorization"):
                value = self._authorization(value, host)
            elif low in _URL_HEADERS:
                value = self.url(value, host)
            elif low not in ("www-authenticate", "proxy-authenticate") and not low.startswith(("sec-", "access-control-")) and (
                    secret_name(name, value) if answer else is_credential(name)):
                value = self.learn(name, value, host)
            out.append((name, self._jwts(value, host)))
        return out

    def _cookie(self, pair: str, host: str) -> str:
        name, eq, value = pair.partition("=")
        if not eq or not value or _MASK.fullmatch(value):
            return pair
        bare = value.strip('"')
        # An ordinary cookie (theme, language, user id) is hidden here but not hunted for everywhere.
        if secret_name(name, bare) or len(bare) >= 16 and _random(bare):
            return name + eq + self.learn(name, bare, host)
        label = re.sub(r"[^a-z0-9_-]+", "-", name.lower()).strip("-")[:32] or "cookie"
        return f"{name}{eq}RAVEN.masked.{label}." + hmac.new(self._key, bare.encode("latin-1", "replace"), "sha256").hexdigest()[:8]

    def _authorization(self, value: str, host: str) -> str:
        scheme, space, rest = value.partition(" ")
        if not space:
            return self.learn("authorization", value, host)
        if scheme.lower() == "basic":
            try:
                self.learn("password", base64.b64decode(rest, validate=True).decode("latin-1").partition(":")[2], host)
            except (binascii.Error, ValueError):
                pass
        return scheme + space + self.learn("authorization", rest.strip(), host)

    def body(self, text: str, mime: str, host: str, *, answer: bool) -> str:
        """``text`` with the credentials of named fields replaced; formatting stays as it was."""
        if not text:
            return text
        if "javascript" in mime or "ecmascript" in mime or mime == "text/css":
            return text
        if mime.startswith("multipart/"):
            return self._jwts(self._multipart(text, host), host)
        start = text[:256].lstrip()
        if not answer and mime == "application/x-www-form-urlencoded" and start[:1] not in "{[" or (
                "=" in start and not re.search(r"[\s{<\[\"]", start)):
            return self._pairs(text, host)
        if start[:1] in "{[" and len(text) <= 4 * 1024 * 1024 and any(_kind(m[1]) for m in _HOLDER.finditer(text)):
            self._nested(text, host)
        tags = "html" in mime or "xml" in mime or not mime
        out, pos = [], 0
        while pos < len(text):
            cut = _BREAK.search(text, pos + SLICE, pos + 2 * SLICE)
            end = cut.end() if cut else pos + 2 * SLICE
            out.append(self._named(text[pos:end], host, tags, answer))
            pos = end
        return "".join(out)

    def _named(self, text: str, host: str, tags: bool, answer: bool) -> str:
        if tags and "<" in text:
            text = _TAG.sub(lambda m: self._tag(m[0], host), text)
            text = _ELEMENT.sub(lambda m: self._element(m, host, answer), text)
        low = text.lower()
        if any(hint in low for hint in _HINTS):
            def assign(m):
                if not _kind(m[1]):
                    return m[0]
                old = m[3] if m[3] is not None else m[4]
                tail = old[len(old.rstrip("\\")):]               # the backslash of an escaped closing quote
                value = old[:len(old) - len(tail)]
                if answer and (len(value) < 6 or re.search(r"\s", value)):
                    return m[0]                              # a label or message, not a value
                new = self._field(m[1], value, host)
                return m[0] if new == value else m[1] + m[2] + ('"' if m[3] is not None else "'") + new + tail
            if '\\"' in text:
                text = _QUOTED.sub(lambda m: m[0] if '\\"' not in m[3] or not _kind(m[1]) or answer and re.search(r"\s", m[3]) else
                                   f'{m[1]}{m[2]}"{self._field(m[1], m[3], host)}', text)
            text = _ASSIGN.sub(assign, text)
            text = _NUMBER.sub(lambda m: m[0] if (new := self._field(m[1], m[3], host)) == m[3] else f'{m[1]}{m[2]}"{new}"', text)
        return self._jwts(text, host)

    def _nested(self, text: str, host: str) -> None:
        """Learn the texts below a secret-named object (``"token": {"value": ...}``)."""
        try:
            stack = [(json.loads(text), "", False)]
        except (ValueError, RecursionError):
            return
        for _ in range(200_000):
            if not stack:
                return
            node, name, inside = stack.pop()
            if isinstance(node, dict):
                stack += [(v, k, inside or isinstance(v, (dict, list)) and _kind(k) == "strong")
                          for k, v in node.items()]
            elif isinstance(node, list):
                stack += [(v, name, inside) for v in node]
            elif inside and isinstance(node, str) and len(node) >= 12 and _random(node):
                self.learn(name or "value", node, host)

    def _element(self, m, host: str, answer: bool) -> str:
        value = m[3].strip()
        if _kind(m[1].rpartition(":")[2]) != "strong" or not value or answer and (len(value) < 6 or re.search(r"\s", value)):
            return m[0]                                      # <key> and <code> are ordinary names in XML
        return f"<{m[1]}{m[2]}{m[3].replace(value, self.learn(m[1].rpartition(':')[2], value, host))}"

    def _tag(self, tag: str, host: str) -> str:
        attrs = {m[1].lower(): (m[2] or m[3] or m[4] or "") for m in _ATTR.finditer(tag)}
        name = attrs.get("name") or attrs.get("id") or attrs.get("property") or ""
        value = attrs.get("value") or attrs.get("content") or ""
        if attrs.get("type", "").lower() == "password":
            name = "password"
        masked = self._field(name, value, host) if len(value) >= 6 and not re.search(r"\s", value) else value
        return tag if masked == value else tag.replace(value, masked)

    def _multipart(self, text: str, host: str) -> str:
        out, pos = [], 0
        for m in _PART.finditer(text):
            header = text.find("\r\n\r\n", m.end(), m.end() + 2000)
            name = _PART_NAME.search(text, m.end(), header) if header > 0 else None
            if m.start() < pos or not name:
                continue
            start = header + 4
            end = text.find("\r\n--", start, start + 8192)
            end = min(len(text), start + 8192) if end < 0 else end
            out += [text[pos:start], self._field(name[1] or name[2], text[start:end], host)]
            pos = end
        return "".join(out) + text[pos:]
