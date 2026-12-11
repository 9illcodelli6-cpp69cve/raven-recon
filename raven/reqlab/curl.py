"""curl command lines to structured requests and back, for reports and the Repeater.

Two directions, both pure text transformations:

* ``parse_curl`` turns a pasted ``curl`` command into a :class:`ParsedCurl`
  (method, URL, ordered headers, body, cookies, basic auth and a few flags).
  It understands bash-style commands, Windows ``cmd`` commands (including the
  ``^"`` form of Chrome's "Copy as cURL (cmd)") and PowerShell commands with
  backtick continuations.
* ``to_curl`` and the other ``to_*`` exporters turn a structured request
  (``method``, ``url``, ``headers``, ``body``) into a reproducible command or
  snippet for the "steps to reproduce" of a report.

Limits, by design:

* Nothing is executed or sent. curl is never spawned, no socket is opened, and
  ``@file`` / cookie-jar / config-file arguments are recorded as references and
  never opened.
* A pasted command is hostile text. The parser accepts exactly one ``curl``
  command and rejects shell operators (``;`` ``|`` ``&`` ``<`` ``>`` ``( )``,
  backticks, ``$( )``, a second command line) with :class:`CurlParseError`, so
  that it cannot be used to carry another command into a later copy-paste.
  In bash and PowerShell, command substitution is also rejected inside double
  quotes, because the shell would run it there too.
* The parser reports what the shell would pass to curl, without expansion:
  variables (``$NAME``, ``%NAME%``), globs, braces and ``~`` stay literal text
  (variables add a warning). curl's own URL globbing is not expanded either.
* bash-style commands are split with :mod:`shlex` in POSIX mode after a
  quote-aware pre-scan. The pre-scan lifts quoted and escaped text out first,
  because ``shlex`` differs from bash inside double quotes, does not know
  ``$'...'`` and is quadratic on very long words.
* Interpreted options: ``-H``, ``-d`` / ``--data`` / ``--data-raw`` /
  ``--data-binary`` / ``--data-urlencode``, ``--json``, ``-F`` /
  ``--form-string``, ``-X``, ``-G``, ``-I``, ``-T``, ``-u``,
  ``--oauth2-bearer``, ``-b``, ``-A``, ``-e``, ``--url``, ``-k``, ``-L``,
  ``--compressed``, ``--http*`` and ``-x``. Every other option is skipped
  (with its value, when curl defines one) and named in ``warnings``; option
  values never appear in warnings. Long options must be spelled out in full,
  ``--next`` ends parsing, and ``-K`` config files are not read.
* cmd commands are read with cmd's caret rules and then the Microsoft C
  runtime's argument rules, that is, as ``curl.exe`` would receive them.
* ``ParsedCurl.headers`` is what the request carries beyond curl's built-in
  defaults (``Host``, ``Accept: */*``, curl's own ``User-Agent``): the ``-H``
  headers in order, then the headers implied by ``-A``, ``-e``, ``-b``,
  ``-u``, ``--oauth2-bearer``, ``-d`` and ``--json``. Multipart bodies are
  described by ``form`` fields and never synthesised.
* Exporters take ``method``, ``url``, ``headers`` and ``body`` only; flags such
  as ``-k`` or a proxy are not re-emitted. Header values may not contain CR, LF
  or NUL. Text is assumed to be UTF-8.
* ``to_curl(shell="bash")`` uses POSIX single quotes; values with control
  characters use ``$'...'``, which needs bash, zsh or ksh rather than plain sh.
* ``to_curl(shell="cmd")`` targets an interactive ``cmd.exe`` prompt with
  default settings (not a batch file, where ``%`` must be doubled, and not
  delayed expansion) and cannot carry carriage returns, tabs or other control
  characters. ``to_curl(shell="powershell")`` calls
  ``curl.exe`` with PowerShell string literals; PowerShell 7.3 or later passes
  them to curl unchanged, while Windows PowerShell 5.1 alters embedded double
  quotes when it starts a native program. Use ``to_powershell_iwr`` there.
* ``redact=True`` replaces sensitive header values, cookies, URL credentials
  and credential-looking query, form and JSON fields with placeholders such as
  ``<REDACTED_AUTHORIZATION>``. Field detection is by name and best effort:
  read an export before publishing it.
"""
from __future__ import annotations

import base64
import json
import re
import shlex
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Optional, Union
from urllib.parse import quote, unquote, urlsplit

from ..analyzers.base import bound, clip, redact as _mask_secret
from ..importers.base import SENSITIVE_HEADERS, ImportedRequest

__all__ = [
    "SOURCE",
    "MAX_COMMAND_CHARS",
    "SHELLS",
    "BODY_KINDS",
    "CurlParseError",
    "CurlExportError",
    "FileRef",
    "FormField",
    "ParsedCurl",
    "parse_curl",
    "to_curl",
    "to_python_requests",
    "to_httpie",
    "to_fetch_js",
    "to_raw_http",
    "to_powershell_iwr",
]

SOURCE = "curl"
MAX_COMMAND_CHARS = 1_048_576
MAX_TOKENS = 10_000
MAX_WARNINGS = 50
MAX_EXPORT_BODY = 8 * 1024 * 1024
MAX_EXPORT_HEADERS = 500
MAX_URL_CHARS = 65_536
CMD_LINE_LIMIT = 8191            # longest command line cmd.exe accepts
SHELLS = ("bash", "cmd", "powershell")
BODY_KINDS = ("none", "raw", "form", "json", "multipart", "binary-file-reference")

_DIALECTS = ("auto",) + SHELLS
_SENTINEL = "\x00"               # stands for a lifted word in the shlex skeleton
_PLAIN_WORD_LIMIT = 64           # longer plain words are lifted (shlex is quadratic)
_MAX_FLAG_CLUSTER = 64
_FORM_CT = "application/x-www-form-urlencoded"
_JSON_CT = "application/json"


class CurlParseError(ValueError):
    """The text is not a single, well-formed curl command."""


class CurlExportError(ValueError):
    """The request cannot be written as the requested command or snippet."""


# --------------------------------------------------------------------------- #
# Result types
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class FileRef:
    """A local file a curl option points at. Recorded only, never opened."""

    option: str                  # e.g. "--data-binary", "--form", "--cookie"
    path: str
    field: str = ""              # form field or --data-urlencode name, if any

    def to_dict(self) -> dict:
        return {"option": self.option, "path": self.path, "field": self.field}


@dataclass(frozen=True)
class FormField:
    """One ``-F`` / ``--form`` part."""

    name: str
    value: Optional[str] = None  # literal content, or None for a file part
    file: Optional[str] = None   # referenced path, never opened
    upload: bool = False         # True for "@file" (upload), False for "<file" (content)
    content_type: str = ""
    filename: str = ""

    def to_dict(self, redact: bool = True) -> dict:
        value = self.value
        if redact and value and _is_sensitive_param(self.name):
            value = _mask_secret(value, keep=0)
        return {
            "name": self.name,
            "value": value,
            "file": self.file,
            "upload": self.upload,
            "content_type": self.content_type,
            "filename": self.filename,
        }


@dataclass
class ParsedCurl:
    """A curl command as a structured request plus what could not be mapped."""

    method: str
    url: str
    headers: tuple = ()                      # ordered (name, value) pairs
    body: Optional[Union[str, bytes]] = None  # bytes only when not valid UTF-8
    body_kind: str = "none"                  # one of BODY_KINDS
    basic_auth_user: Optional[str] = None
    basic_auth_password: Optional[str] = field(default=None, repr=False)
    cookies: tuple = ()                      # ordered (name, value) pairs
    cookie_file: Optional[str] = None        # -b <file>: recorded, never opened
    form: tuple = ()                         # FormField, for multipart bodies
    file_refs: tuple = ()                    # FileRef, every file the command names
    insecure: bool = False
    follow_redirects: bool = False
    compressed: bool = False
    http_version: Optional[str] = None       # "1.0", "1.1", "2", "2-prior-knowledge", "3"
    proxy: Optional[str] = None              # recorded, never used
    removed_headers: tuple = ()              # names given as "Name:" (curl drops them)
    extra_urls: tuple = ()                   # URLs after the first one
    dialect: str = "bash"                    # how the command line was read
    warnings: tuple = ()

    def __repr__(self) -> str:  # headers and body can hold credentials
        return (
            f"ParsedCurl(method={self.method!r}, url={_redact_url(self.url)!r}, "
            f"headers={len(self.headers)}, body_kind={self.body_kind!r}, dialect={self.dialect!r})"
        )

    @property
    def flags(self) -> dict:
        return {
            "insecure": self.insecure,
            "follow_redirects": self.follow_redirects,
            "compressed": self.compressed,
            "http_version": self.http_version,
            "proxy": self.proxy,
        }

    @property
    def body_text(self) -> Optional[str]:
        """The body as text; undecodable bytes become U+FFFD."""
        if isinstance(self.body, bytes):
            return self.body.decode("utf-8", "replace")
        return self.body

    def to_request(self) -> ImportedRequest:
        """The shared request type. Repeated header names are merged into one value."""
        merged: dict = {}
        for name, value in self.headers:
            if name in merged:
                joiner = "; " if name.lower() == "cookie" else ", "
                merged[name] = merged[name] + joiner + value
            else:
                merged[name] = value
        return ImportedRequest(
            method=self.method,
            url=self.url,
            headers=merged,
            body=self.body_text,
            source=SOURCE,
            tags=("binary-body",) if isinstance(self.body, bytes) else (),
        )

    def to_dict(self, redact: bool = True) -> dict:
        """JSON-ready form. The basic-auth password is masked even with ``redact=False``."""
        headers = self.headers
        cookies = self.cookies
        url = self.url
        proxy = self.proxy
        body: Any = self.body
        if redact:
            headers = tuple(
                (n, _redact_header_value(n, v, _mask) if _is_sensitive_header(n) else v)
                for n, v in headers
            )
            cookies = tuple((n, _mask_secret(v, keep=0)) for n, v in cookies)
            url = _redact_url(url)
            proxy = _redact_url(proxy) if proxy else proxy
            if isinstance(body, str):
                body = _redact_body(body, _header_value(self.headers, "content-type"))
        body_base64 = None
        if isinstance(body, bytes):
            body_base64 = base64.b64encode(body).decode("ascii")
            body = None
        auth = None
        if self.basic_auth_user is not None or self.basic_auth_password is not None:
            password = self.basic_auth_password
            auth = {
                "user": self.basic_auth_user,
                "password": None if password is None else "<REDACTED_PASSWORD>",
            }
        return {
            "method": self.method,
            "url": url,
            "headers": [[n, v] for n, v in headers],
            "body": body,
            "body_base64": body_base64,
            "body_kind": self.body_kind,
            "basic_auth": auth,
            "cookies": [[n, v] for n, v in cookies],
            "cookie_file": self.cookie_file,
            "form": [f.to_dict(redact) for f in self.form],
            "file_refs": [f.to_dict() for f in self.file_refs],
            "flags": dict(self.flags, proxy=proxy),
            "removed_headers": list(self.removed_headers),
            "extra_urls": [_redact_url(u) if redact else u for u in self.extra_urls],
            "dialect": self.dialect,
            "warnings": list(self.warnings),
        }


class _Notes:
    """De-duplicated, bounded warning list."""

    def __init__(self) -> None:
        self.items: list = []
        self._seen: set = set()

    def add(self, message: str) -> None:
        if message in self._seen:
            return
        self._seen.add(message)
        if len(self.items) < MAX_WARNINGS:
            self.items.append(message)
        elif len(self.items) == MAX_WARNINGS:
            self.items.append("further warnings were dropped")


# --------------------------------------------------------------------------- #
# Redaction helpers
# --------------------------------------------------------------------------- #

_HEADER_WORDS = frozenset({
    "authorization", "auth", "key", "apikey", "token", "secret", "session",
    "sessionid", "sid", "password", "cookie", "csrf", "xsrf", "jwt", "bearer",
    "signature", "credential", "credentials",
})
_SECRET_FRAGMENTS = ("token", "secret", "passw", "apikey", "credential", "signature", "session", "sessid")
_PARAM_NAMES = frozenset({"key", "auth", "authorization", "pass", "pwd", "pin", "otp", "sig", "sid", "jwt"})
_AUTH_SCHEMES = frozenset({
    "basic", "bearer", "digest", "negotiate", "ntlm", "token", "oauth", "hawk",
    "jwt", "apikey", "dpop", "aws4-hmac-sha256",
})
_NON_ALNUM = re.compile(r"[^A-Za-z0-9]+")
_URL_HEAD = re.compile(r"((?:[A-Za-z][A-Za-z0-9+.-]{0,30}://)?)([^/?#]*)")
_MAX_REDACT_PARSE = 2_000_000


def _placeholder(name: str) -> str:
    label = _NON_ALNUM.sub("_", str(name)).strip("_").upper()[:40]
    return f"<REDACTED_{label}>" if label else "<REDACTED>"


def _mask(name: str, secret: str) -> str:
    return _mask_secret(secret, keep=0)


def _named(name: str, secret: str) -> str:
    return _placeholder(name)


def _is_sensitive_header(name: str) -> bool:
    low = name.lower()
    if low in SENSITIVE_HEADERS:
        return True
    if _HEADER_WORDS.intersection(_NON_ALNUM.split(low)):
        return True
    return any(fragment in low for fragment in _SECRET_FRAGMENTS)


def _is_sensitive_param(name: str) -> bool:
    low = _NON_ALNUM.sub("", name.lower())
    return low in _PARAM_NAMES or any(fragment in low for fragment in _SECRET_FRAGMENTS)


def _redact_header_value(name: str, value: str, hide: Callable[[str, str], str]) -> str:
    low = name.lower()
    if low == "cookie":
        pieces = []
        for piece in value.split(";")[:500]:
            cname, eq, cvalue = piece.strip().partition("=")
            if eq and cname and len(cname) <= 64:
                pieces.append(f"{cname}={hide('cookie', cvalue)}")
            elif piece.strip():
                pieces.append(hide("cookie", piece.strip()))
        return "; ".join(pieces)
    if low in ("authorization", "proxy-authorization"):
        scheme, sep, rest = value.partition(" ")
        if sep and rest.strip() and scheme.lower() in _AUTH_SCHEMES:
            return f"{scheme} {hide(name, rest.strip())}"
    return hide(name, value)


def _redact_pairs(text: str) -> str:
    """Replace values of credential-looking ``name=value`` pairs joined by ``&``."""
    out = []
    for piece in text.split("&"):
        name, eq, value = piece.partition("=")
        if eq and value and _is_sensitive_param(unquote(name)):
            piece = f"{name}={_placeholder(unquote(name))}"
        out.append(piece)
    return "&".join(out)


def _redact_url(url: Any) -> str:
    """Hide ``user:password@`` and credential-looking query or fragment fields."""
    text = str(url)
    head = _URL_HEAD.match(text)
    if "@" in head.group(2):
        host = head.group(2).rpartition("@")[2]
        text = f"{head.group(1)}<REDACTED_URL_CREDENTIALS>@{host}{text[head.end():]}"
    base, hash_, fragment = text.partition("#")
    path, mark, query = base.partition("?")
    if query:
        query = _redact_pairs(query)
    if fragment and "=" in fragment:
        fragment = _redact_pairs(fragment)
    return path + mark + query + hash_ + fragment


def _redact_json(value: Any) -> int:
    """Mask values under credential-looking keys in place; returns how many changed."""
    changed = 0
    stack = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for key in list(node):
                item = node[key]
                if (isinstance(key, str) and _is_sensitive_param(key)
                        and not (item is None or item == "" or isinstance(item, bool))):
                    node[key] = _placeholder(key)
                    changed += 1
                elif isinstance(item, (dict, list)):
                    stack.append(item)
        elif isinstance(node, list):
            stack.extend(item for item in node if isinstance(item, (dict, list)))
    return changed


def _redact_body(body: str, content_type: str) -> str:
    """Best-effort masking of credential fields in JSON and form-encoded bodies."""
    if not body or len(body) > _MAX_REDACT_PARSE:
        return body
    ctype = content_type.lower()
    lead = body.lstrip()[:1]
    if "json" in ctype or (not ctype and lead in ("{", "[")):
        try:
            document = json.loads(body)
        except (ValueError, RecursionError):
            return body
        if isinstance(document, (dict, list)) and _redact_json(document):
            return json.dumps(document, ensure_ascii=False, separators=(",", ":"))
        return body
    looks_form = "=" in body and not _WHITESPACE.search(body) and lead not in ("{", "[", "<")
    if "x-www-form-urlencoded" in ctype or (not ctype and looks_form):
        return _redact_pairs(body)
    return body


_WHITESPACE = re.compile(r"\s")


def _header_value(headers: Any, name: str) -> str:
    """Last value of ``name`` (case-insensitive) in ordered header pairs, or ''."""
    found = ""
    for key, value in headers:
        if key.lower() == name:
            found = value
    return found


# --------------------------------------------------------------------------- #
# Command-line scanners (one per shell dialect)
# --------------------------------------------------------------------------- #

def _operator(symbol: str, offset: int) -> CurlParseError:
    return CurlParseError(
        f"shell operator {symbol!r} at offset {offset}: only a single curl command "
        "without pipes, redirections, command separators or substitutions is accepted"
    )


def _second_command(text: str, offset: int) -> None:
    """A line break ends the command; anything after it would be another command."""
    if text[offset:].strip():
        raise CurlParseError(
            f"line break at offset {offset} starts a second command line; "
            "join continued lines with the shell's continuation character"
        )


_VAR_NOTE = "a shell variable reference was kept as literal text (variables are not expanded)"
_VAR_START = re.compile(r"[A-Za-z_{0-9@*#?$!-]")
_ESCAPED_BYTES = re.compile("[\udc80-\udcff]")

_BASH_PLAIN = re.compile(r"[^ \t\n\\'\"$`;|&<>()#]+")
_BASH_DQ_STOP = re.compile(r'[\\"$`]')
_ANSI_STOP = re.compile(r"[\\']")
_ANSI_ESCAPE = re.compile(
    r"""\\(?:
        (?P<pair>u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2})
      | u(?P<u4>[0-9a-fA-F]{1,4})
      | U(?P<u8>[0-9a-fA-F]{1,8})
      | x(?P<hex>[0-9a-fA-F]{1,2})
      | (?P<oct>[0-7]{1,3})
      | c(?P<ctl>.)
      | (?P<simple>.)
    )""",   # a \\uD83D\\uDE00 surrogate pair is read as the one character it stands for
    re.S | re.X,
)
_ANSI_SIMPLE = {
    "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n",
    "r": "\r", "t": "\t", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?",
}


def _byte_char(value: int) -> str:
    """One byte of an ANSI-C escape: ASCII as itself, others in surrogateescape form."""
    value &= 0xFF
    return chr(value) if value < 0x80 else chr(0xDC00 + value)


def _code_point(value: int) -> str:
    if value > 0x10FFFF or 0xD800 <= value <= 0xDFFF:
        return "\ufffd"
    return chr(value)


def _ansi_replace(match: "re.Match") -> str:
    kind = match.lastgroup
    text = match.group(kind)
    if kind == "simple":
        return _ANSI_SIMPLE.get(text, "\\" + text)
    if kind == "hex":
        return _byte_char(int(text, 16))
    if kind == "oct":
        return _byte_char(int(text, 8))
    if kind == "ctl":
        return chr(ord(text) & 0x1F)
    if kind == "pair":
        high = int(text[1:5], 16)
        low = int(text[7:11], 16)
        return chr(0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00))
    return _code_point(int(text, 16))


def _closing_quote(text: str, pos: int, stop: "re.Pattern") -> int:
    """Index of the quote that closes a backslash-escaping string, or -1."""
    while True:
        found = stop.search(text, pos)
        if found is None:
            return -1
        if text[found.start()] != "\\":
            return found.start()
        pos = found.start() + 2


def _ansi_c(text: str, pos: int, notes: _Notes) -> tuple:
    """Decode a bash ``$'...'`` string starting after the opening quote."""
    end = _closing_quote(text, pos, _ANSI_STOP)
    if end < 0:
        raise CurlParseError("unterminated $'...' string")
    raw = text[pos:end]
    if "\\" in raw:
        raw = _ANSI_ESCAPE.sub(_ansi_replace, raw)
        cut = raw.find("\x00")
        if cut >= 0:
            # bash ends the string at an escaped NUL; report the same argument.
            raw = raw[:cut]
            notes.add("an escaped NUL ends a $'...' string in bash; the rest of that string was dropped")
        if _ESCAPED_BYTES.search(raw):
            # \xHH and octal escapes are bytes: stitch UTF-8 sequences back together.
            raw = raw.encode("utf-8", "surrogateescape").decode("utf-8", "surrogateescape")
    return raw, end + 1


def _bash_dquote(text: str, pos: int, parts: list, notes: _Notes) -> int:
    """Read a bash double-quoted string starting after the opening quote."""
    size = len(text)
    while True:
        stop = _BASH_DQ_STOP.search(text, pos)
        if stop is None:
            raise CurlParseError("unterminated double-quoted string")
        at = stop.start()
        if at > pos:
            parts.append(text[pos:at])
        char = text[at]
        if char == '"':
            return at + 1
        if char == "\\":
            if at + 1 >= size:
                raise CurlParseError("unterminated double-quoted string")
            follower = text[at + 1]
            if follower == "\n":
                pass
            elif follower in '$`"\\':
                parts.append(follower)
            else:
                parts.append("\\" + follower)
            pos = at + 2
            continue
        if char == "`":
            raise _operator("`", at)
        follower = text[at + 1:at + 2]
        if follower == "(":
            raise _operator("$(", at)
        if _VAR_START.match(follower):
            notes.add(_VAR_NOTE)
        parts.append("$")
        pos = at + 1


def _scan_bash(text: str, notes: _Notes) -> list:
    """bash / sh / zsh: pre-scan, then word splitting with ``shlex`` in POSIX mode."""
    size = len(text)
    pos = 0
    skeleton: list = []
    lifted: list = []
    parts: list = []
    in_word = False
    lift = False

    def flush() -> None:
        nonlocal in_word, lift
        if not in_word:
            return
        word = "".join(parts)
        if lift or len(word) > _PLAIN_WORD_LIMIT:
            lifted.append(word)
            skeleton.append(_SENTINEL)
        else:
            skeleton.append(word)
        if len(skeleton) > MAX_TOKENS:
            raise CurlParseError(f"more than {MAX_TOKENS} arguments")
        parts.clear()
        in_word = False
        lift = False

    while pos < size:
        plain = _BASH_PLAIN.match(text, pos)
        if plain is not None:
            parts.append(plain.group())
            in_word = True
            pos = plain.end()
            continue
        char = text[pos]
        if char in " \t":
            flush()
            pos += 1
        elif char == "\n":
            flush()
            _second_command(text, pos)
            break
        elif char == "\\":
            if pos + 1 >= size:
                break                    # a trailing continuation with nothing after it
            follower = text[pos + 1]
            if follower != "\n":
                parts.append(follower)
                in_word = lift = True
            pos += 2
        elif char == "'":
            end = text.find("'", pos + 1)
            if end < 0:
                raise CurlParseError("unterminated single-quoted string")
            parts.append(text[pos + 1:end])
            in_word = lift = True
            pos = end + 1
        elif char == '"':
            pos = _bash_dquote(text, pos + 1, parts, notes)
            in_word = lift = True
        elif char == "$":
            follower = text[pos + 1:pos + 2]
            if follower == "'":
                value, pos = _ansi_c(text, pos + 2, notes)
                parts.append(value)
                in_word = lift = True
            elif follower == '"':
                pos += 1             # $"..." is a locale-translated "..." string
            elif follower == "(":
                raise _operator("$(", pos)
            else:
                if _VAR_START.match(follower):
                    notes.add(_VAR_NOTE)
                parts.append("$")
                in_word = lift = True
                pos += 1
        elif char == "#":
            if in_word:
                parts.append("#")
                pos += 1
            else:
                notes.add("a shell comment was ignored")
                end = text.find("\n", pos)
                pos = size if end < 0 else end
        else:
            raise _operator(char, pos)
    flush()
    words = shlex.split(" ".join(skeleton), posix=True)
    restore = iter(lifted)
    return [next(restore) if word == _SENTINEL else word for word in words]


_CMD_PLAIN = re.compile(r'[^"^&|<>\n]+')
_CMD_QUOTED = re.compile(r'[^"\n]+')
_CMD_VARIABLE = re.compile(r"%[A-Za-z_][A-Za-z0-9_]{0,60}%")
_CRT_PLAIN = re.compile(r'[^\\" \t]+')
_CRT_QUOTED_PLAIN = re.compile(r'[^\\"]+')
_BACKSLASHES = re.compile(r"\\+")


def _scan_cmd(text: str, notes: _Notes) -> list:
    """Windows cmd.exe: caret escapes first, then the C runtime's argument rules."""
    size = len(text)
    pos = 0
    line: list = []
    quoted = False
    while pos < size:
        run = (_CMD_QUOTED if quoted else _CMD_PLAIN).match(text, pos)
        if run is not None:
            line.append(run.group())
            pos = run.end()
            continue
        char = text[pos]
        if char == '"':
            quoted = not quoted
            line.append(char)
            pos += 1
        elif char == "\n":
            _second_command(text, pos)   # a cmd quote never spans a line break
            break
        elif char == "^":
            if pos + 1 >= size:
                break
            follower = text[pos + 1]
            if follower == "\n":
                # Caret before a line break joins the lines and escapes the next character.
                pos += 2
                if pos < size:
                    line.append(text[pos])
                    pos += 1
            else:
                line.append(follower)
                pos += 2
        else:
            raise _operator(char, pos)
    if _CMD_VARIABLE.search(text):
        notes.add("a %NAME% variable reference was kept as literal text (variables are not expanded)")
    return _crt_split("".join(line))


def _crt_split(line: str) -> list:
    """Split a Windows command line the way the Microsoft C runtime builds argv."""
    size = len(line)
    pos = 0
    args: list = []
    while True:
        while pos < size and line[pos] in " \t":
            pos += 1
        if pos >= size:
            return args
        parts: list = []
        quoted = False
        while pos < size:
            run = (_CRT_QUOTED_PLAIN if quoted else _CRT_PLAIN).match(line, pos)
            if run is not None:
                parts.append(run.group())
                pos = run.end()
                continue
            char = line[pos]
            if char == "\\":
                start = pos
                pos = _BACKSLASHES.match(line, pos).end()
                count = pos - start
                if pos < size and line[pos] == '"':
                    parts.append("\\" * (count // 2))
                    if count % 2:
                        parts.append('"')
                        pos += 1
                else:
                    parts.append("\\" * count)
            elif char == '"':
                if quoted and line[pos + 1:pos + 2] == '"':
                    parts.append('"')
                    pos += 2
                else:
                    quoted = not quoted
                    pos += 1
            else:
                break                    # unquoted blank ends the argument
        if quoted:
            raise CurlParseError("unterminated double-quoted string")
        args.append("".join(parts))
        if len(args) > MAX_TOKENS:
            raise CurlParseError(f"more than {MAX_TOKENS} arguments")


# PowerShell accepts typographic quotes wherever it accepts ASCII ones.
_PS_SQ = "'\u2018\u2019\u201a\u201b"
_PS_DQ = '"\u201c\u201d\u201e'
_PS_PLAIN = re.compile("[^\\s`$;|&<>(){}#@" + _PS_SQ + _PS_DQ + "]+")
_PS_SQ_STOP = re.compile("[" + _PS_SQ + "]")
_PS_DQ_STOP = re.compile("[`$" + _PS_DQ + "]")
_PS_UNICODE = re.compile(r"u\{([0-9A-Fa-f]{1,6})\}")
_PS_ESCAPES = {
    "0": "\x00", "a": "\a", "b": "\b", "e": "\x1b", "f": "\f",
    "n": "\n", "r": "\r", "t": "\t", "v": "\v",
}


def _ps_escape(text: str, pos: int) -> tuple:
    """Decode the PowerShell backtick escape whose backtick is at ``pos``."""
    follower = text[pos + 1]
    if follower == "u":
        code = _PS_UNICODE.match(text, pos + 1)
        if code is not None:
            return _code_point(int(code.group(1), 16)), code.end()
    return _PS_ESCAPES.get(follower, follower), pos + 2


def _ps_variable(text: str, at: int, notes: _Notes) -> None:
    follower = text[at + 1:at + 2]
    if follower == "(":
        raise _operator("$(", at)
    if _VAR_START.match(follower):
        notes.add(_VAR_NOTE)


def _scan_powershell(text: str, notes: _Notes) -> list:
    """PowerShell: backtick escapes, '' and "" doubling, typographic quotes."""
    size = len(text)
    pos = 0
    tokens: list = []
    parts: list = []
    in_word = False

    def flush() -> None:
        nonlocal in_word
        if in_word:
            tokens.append("".join(parts))
            if len(tokens) > MAX_TOKENS:
                raise CurlParseError(f"more than {MAX_TOKENS} arguments")
            parts.clear()
            in_word = False

    while pos < size:
        plain = _PS_PLAIN.match(text, pos)
        if plain is not None:
            parts.append(plain.group())
            in_word = True
            pos = plain.end()
            continue
        char = text[pos]
        if char == "\n":
            flush()
            _second_command(text, pos)
            break
        if char.isspace():
            flush()
            pos += 1
        elif char == "`":
            if pos + 1 >= size:
                break                    # a trailing continuation with nothing after it
            if text[pos + 1] == "\n":
                pos += 2
            else:
                value, pos = _ps_escape(text, pos)
                parts.append(value)
                in_word = True
        elif char in _PS_SQ or char in _PS_DQ:
            opens_word = not in_word
            if char in _PS_SQ:
                pos = _ps_single(text, pos + 1, parts)
            else:
                pos = _ps_double(text, pos + 1, parts, notes)
            in_word = True
            if opens_word:
                flush()                  # a leading quoted string is an argument of its own
        elif char == "$":
            _ps_variable(text, pos, notes)
            parts.append("$")
            in_word = True
            pos += 1
        elif char == "#":
            if in_word:
                parts.append("#")
                pos += 1
            else:
                notes.add("a shell comment was ignored")
                end = text.find("\n", pos)
                pos = size if end < 0 else end
        elif char == "@":
            follower = text[pos + 1:pos + 2]
            if not in_word and follower and follower in _PS_SQ + _PS_DQ:
                raise CurlParseError("PowerShell here-strings are not supported")
            if not in_word and (follower.isalpha() or follower == "_"):
                notes.add(_VAR_NOTE)     # @name splats a variable in PowerShell
            parts.append("@")
            in_word = True
            pos += 1
        else:
            raise _operator(char, pos)
    flush()
    if "--%" in tokens:
        raise CurlParseError("the PowerShell stop-parsing token --% is not supported")
    return tokens


def _ps_single(text: str, pos: int, parts: list) -> int:
    while True:
        stop = _PS_SQ_STOP.search(text, pos)
        if stop is None:
            raise CurlParseError("unterminated single-quoted string")
        at = stop.start()
        parts.append(text[pos:at])
        follower = text[at + 1:at + 2]
        if follower and follower in _PS_SQ:
            parts.append(follower)       # a doubled quote is one literal quote
            pos = at + 2
            continue
        return at + 1


def _ps_double(text: str, pos: int, parts: list, notes: _Notes) -> int:
    while True:
        stop = _PS_DQ_STOP.search(text, pos)
        if stop is None:
            raise CurlParseError("unterminated double-quoted string")
        at = stop.start()
        parts.append(text[pos:at])
        char = text[at]
        if char == "`":
            if at + 1 >= len(text):
                raise CurlParseError("unterminated double-quoted string")
            value, pos = _ps_escape(text, at)
            parts.append(value)
        elif char == "$":
            _ps_variable(text, at, notes)
            parts.append("$")
            pos = at + 1
        else:
            follower = text[at + 1:at + 2]
            if follower and follower in _PS_DQ:
                parts.append(follower)
                pos = at + 2
                continue
            return at + 1


_DETECT_STOP = re.compile(r"""['"\\^`$]""")
_DQ_END = re.compile(r'[\\"]')
_WINDOWS_MARK = re.compile('\\^["\n]|`\n|"[^"]*"|[' + _PS_SQ + "]")


def _detect_dialect(text: str) -> str:
    """Pick the shell dialect from continuation and quoting markers.

    ``curl.exe`` commands are Windows commands: PowerShell when a single quote or
    a backtick continuation appears outside double quotes, otherwise cmd. Other
    commands are read with bash quoting until a caret before a quote or line
    break (cmd) or a backtick before a line break (PowerShell) shows up outside
    quotes; without such a marker the command is bash.
    """
    words = text.split(None, 1)
    first = words[0].lower().strip("\"'") if words else ""
    if first.endswith("curl.exe"):
        for mark in _WINDOWS_MARK.finditer(text):
            found = mark.group()
            if found[0] == "^":
                return "cmd"
            if found[0] != '"':
                return "powershell"
        return "cmd"
    size = len(text)
    pos = 0
    while pos < size:
        stop = _DETECT_STOP.search(text, pos)
        if stop is None:
            break
        at = stop.start()
        char = text[at]
        follower = text[at + 1:at + 2]
        if char == "\\":
            pos = at + 2
        elif char in "'\"" or (char == "$" and follower == "'"):
            if char == "'":
                end = text.find("'", at + 1)
            elif char == '"':
                end = _closing_quote(text, at + 1, _DQ_END)
            else:
                end = _closing_quote(text, at + 2, _ANSI_STOP)
            if end < 0:
                return "bash"
            pos = end + 1
        elif char == "^" and follower in ('"', "\n"):
            return "cmd"
        elif char == "`" and follower == "\n":
            return "powershell"
        else:
            pos = at + 1
    return "bash"


_SCANNERS = {"bash": _scan_bash, "cmd": _scan_cmd, "powershell": _scan_powershell}


# --------------------------------------------------------------------------- #
# curl option interpretation
# --------------------------------------------------------------------------- #

# Long options that consume the next argument (curl 8.x). Needed so that the
# value of an option this module ignores is not mistaken for a URL.
_LONG_WITH_VALUE = frozenset("""
abstract-unix-socket alt-svc aws-sigv4 cacert capath cert cert-type ciphers config
connect-timeout connect-to continue-at cookie cookie-jar create-file-mode crlfile
curves data data-ascii data-binary data-raw data-urlencode delegation dns-interface
dns-ipv4-addr dns-ipv6-addr dns-servers doh-url dump-header ech egd-file engine
etag-compare etag-save expect100-timeout form form-string ftp-account
ftp-alternative-to-user ftp-method ftp-port ftp-ssl-ccc-mode happy-eyeballs-timeout-ms
haproxy-clientip header hostpubmd5 hostpubsha256 hsts interface ip-tos ipfs-gateway
json keepalive-cnt keepalive-time key key-type krb libcurl limit-rate local-port
login-options mail-auth mail-from mail-rcpt max-filesize max-redirs max-time
netrc-file noproxy oauth2-bearer output output-dir parallel-max pass pinnedpubkey
preproxy proto proto-default proto-redir proxy proxy-cacert proxy-capath proxy-cert
proxy-cert-type proxy-ciphers proxy-crlfile proxy-header proxy-key proxy-key-type
proxy-pass proxy-pinnedpubkey proxy-service-name proxy-tls13-ciphers proxy-tlsauthtype
proxy-tlspassword proxy-tlsuser proxy-user proxy1.0 pubkey quote random-file range
rate referer request request-target resolve retry retry-delay retry-max-time
sasl-authzid service-name sigalgs socks4 socks4a socks5 socks5-gssapi-service
socks5-hostname speed-limit speed-time stderr telnet-option tftp-blksize time-cond
tls-max tls13-ciphers tlsauthtype tlspassword tlsuser trace trace-ascii trace-config
unix-socket upload-file upload-flags url url-query user user-agent variable
vlan-priority write-out
""".split())
_SHORT_WITH_VALUE = frozenset("AbcCdDeEFHKmoPQrtTuUwxXyYz")
_SHORT_NAMES = {
    "H": "header", "d": "data", "F": "form", "X": "request", "G": "get",
    "I": "head", "u": "user", "b": "cookie", "A": "user-agent", "e": "referer",
    "k": "insecure", "L": "location", "x": "proxy", "T": "upload-file",
    "0": "http1.0", ":": "next", "s": "silent", "S": "show-error",
    "v": "verbose", "i": "include", "f": "fail", "g": "globoff",
    "N": "no-buffer", "#": "progress-bar",
}
# Options that change nothing about the request itself: skipped without a warning.
_QUIET_FLAGS = frozenset({
    "silent", "show-error", "verbose", "include", "fail", "fail-with-body",
    "no-buffer", "progress-bar", "no-progress-meter", "globoff",
})
_HTTP_VERSIONS = {
    "http0.9": "0.9", "http1.0": "1.0", "http1.1": "1.1", "http2": "2",
    "http2-prior-knowledge": "2-prior-knowledge", "http3": "3", "http3-only": "3",
}
_BOOLEAN_FIELDS = {
    "insecure": "insecure", "location": "follow_redirects",
    "location-trusted": "follow_redirects", "compressed": "compressed",
}
_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,30}://")
_URL_GLOB = re.compile(r"\{[^{}]{0,200}\}|\[[^\[\]:]{1,50}-[^\[\]:]{1,50}\]")
_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}")
_FORM_ATTRS = frozenset({"type", "filename", "headers", "encoder"})


def _option_label(name: str) -> str:
    return clip(name, 40)


class _Interpreter:
    """Applies curl's option semantics to an argument list."""

    def __init__(self, notes: _Notes) -> None:
        self.notes = notes
        self.urls: list = []
        self.headers: list = []
        self.removed: list = []
        self.method: Optional[str] = None
        self.use_get = False
        self.head = False
        self.upload = False
        self.data: Optional[str] = None      # literal body text collected so far
        self.has_data = False
        self.data_files = False
        self.json = False
        self.form: list = []
        self.file_refs: list = []
        self.user: Optional[str] = None
        self.password: Optional[str] = None
        self.bearer: Optional[str] = None
        self.cookie_strings: list = []
        self.cookie_file: Optional[str] = None
        self.user_agent: Optional[str] = None
        self.referer: Optional[str] = None
        self.flags = {"insecure": False, "follow_redirects": False, "compressed": False}
        self.http_version: Optional[str] = None
        self.proxy: Optional[str] = None

    # -- helpers --------------------------------------------------------- #

    def clean(self, value: str, what: str) -> str:
        """Text for a non-body field: undecodable bytes cannot be kept there."""
        if _ESCAPED_BYTES.search(value):
            self.notes.add(f"bytes that are not valid UTF-8 in {what} were replaced")
            value = _ESCAPED_BYTES.sub("\ufffd", value)
        return value

    def add_data(self, text: str, joiner: str = "&") -> None:
        self.data = text if self.data is None else self.data + joiner + text
        self.has_data = True

    def add_file(self, option: str, path: str, field_name: str = "") -> None:
        self.file_refs.append(FileRef(option, self.clean(path, "a file reference"), field_name))

    # -- option handlers ------------------------------------------------- #

    def run(self, tokens: list) -> None:
        count = len(tokens)
        index = 1
        positional = False
        while index < count:
            token = tokens[index]
            index += 1
            if positional or len(token) < 2 or token[0] != "-":
                self.urls.append(token)
                continue
            if token == "--":
                positional = True
                continue
            if token.startswith("--"):
                name = token[2:]
                if name in _LONG_WITH_VALUE:
                    if index >= count:
                        raise CurlParseError(f"option --{name} requires a value")
                    value = tokens[index]
                    index += 1
                    self.option(name, value, "--" + name)
                elif not self.flag(name, "--" + _option_label(name.partition("=")[0])):
                    return
                continue
            letters = token[1:]
            offset = 0
            while offset < len(letters):
                letter = letters[offset]
                offset += 1
                name = _SHORT_NAMES.get(letter, "")
                label = "-" + _option_label(letter)
                if letter in _SHORT_WITH_VALUE:
                    value = letters[offset:]
                    if not value:
                        if index >= count:
                            raise CurlParseError(f"option {label} requires a value")
                        value = tokens[index]
                        index += 1
                    self.option(name, value, label)
                    break
                if offset > _MAX_FLAG_CLUSTER:
                    raise CurlParseError("malformed option: too many combined short flags")
                if not self.flag(name, label):
                    return

    def flag(self, name: str, label: str) -> bool:
        """Apply a valueless option. Returns False when parsing must stop."""
        if name in _BOOLEAN_FIELDS:
            self.flags[_BOOLEAN_FIELDS[name]] = True
        elif name.startswith("no-") and name[3:] in _BOOLEAN_FIELDS:
            self.flags[_BOOLEAN_FIELDS[name[3:]]] = False
        elif name == "get":
            self.use_get = True
        elif name == "head":
            self.head = True
        elif name in _HTTP_VERSIONS:
            self.http_version = _HTTP_VERSIONS[name]
        elif name == "next":
            self.notes.add("--next separates several requests; only the first one was parsed")
            return False
        elif name not in _QUIET_FLAGS:
            self.notes.add(f"option {label} is not interpreted and was ignored")
        return True

    def option(self, name: str, value: str, label: str) -> None:
        """Apply an option that takes a value."""
        if name == "header":
            self.header(value)
        elif name in ("data", "data-ascii"):
            if value.startswith("@"):
                self.data_file("--data", value[1:])
            else:
                self.add_data(value)
        elif name == "data-raw":
            self.add_data(value)
        elif name == "data-binary":
            if value.startswith("@"):
                self.data_file("--data-binary", value[1:])
            else:
                self.add_data(value)
        elif name == "data-urlencode":
            self.data_urlencode(value)
        elif name == "json":
            self.json = True
            if value.startswith("@"):
                self.data_file("--json", value[1:])
            else:
                self.add_data(value, "")
        elif name in ("form", "form-string"):
            self.form_field(value, literal=name == "form-string")
        elif name == "request":
            self.method = self.clean(value, "the method")
        elif name == "user":
            user, colon, password = self.clean(value, "the credentials").partition(":")
            self.user = user
            self.password = password if colon else None
            if not colon:
                self.notes.add("-u has no password (curl would prompt for it); no Authorization header was derived")
        elif name == "cookie":
            value = self.clean(value, "a cookie")
            if "=" in value:
                self.cookie_strings.append(value)
            else:
                self.cookie_file = value
                self.add_file("--cookie", value)
                self.notes.add("-b names a cookie file; it was recorded and not read")
        elif name == "user-agent":
            self.user_agent = self.clean(value, "the user agent")
        elif name == "referer":
            value = self.clean(value, "the referer")
            self.referer = value[:-5] if value.endswith(";auto") else value
        elif name == "proxy":
            self.proxy = self.clean(value, "the proxy")
        elif name == "url":
            self.urls.append(value)
        elif name == "upload-file":
            self.upload = True
            self.add_file("--upload-file", value)
            self.notes.add("-T uploads a file; it was recorded and not read")
        elif name == "oauth2-bearer":
            self.bearer = self.clean(value, "the bearer token")
        else:
            self.notes.add(f"option {label} is not interpreted; it and its value were ignored")

    def header(self, value: str) -> None:
        value = self.clean(value, "a header")
        if value.startswith("@"):
            self.add_file("--header", value[1:])
            self.notes.add("-H names a header file; it was recorded and not read")
            return
        name, colon, content = value.partition(":")
        name = name.strip()
        if colon and name:
            content = content.strip(" \t")
            if not content:
                self.removed.append(name)    # "Name:" makes curl drop that header
                return
        elif not colon and value.rstrip().endswith(";") and value.rstrip()[:-1].strip():
            name, content = value.rstrip()[:-1].strip(), ""   # "Name;" sends an empty header
        else:
            self.notes.add("a malformed -H value was ignored")
            return
        if not _TOKEN.fullmatch(name):
            self.notes.add("a header name contains characters that are not valid in HTTP")
        if "\n" in content or "\r" in content:
            self.notes.add("a header value contains a line break")
        self.headers.append((name, content))

    def data_file(self, option: str, path: str) -> None:
        self.has_data = True
        self.data_files = True
        self.add_file(option, path)

    def data_urlencode(self, value: str) -> None:
        equals = value.find("=")
        at = value.find("@")
        if equals >= 0:
            name, content, is_file = value[:equals], value[equals + 1:], False
        elif at >= 0:
            name, content, is_file = value[:at], value[at + 1:], True
        else:
            name, content, is_file = "", value, False
        if is_file:
            self.has_data = True
            self.data_files = True
            self.add_file("--data-urlencode", content, self.clean(name, "a field name"))
            return
        # curl percent-encodes everything but unreserved characters, then turns %20 into "+".
        encoded = quote(content.encode("utf-8", "surrogateescape"), safe="-._~").replace("%20", "+")
        self.add_data(f"{name}={encoded}" if name else encoded)

    def form_field(self, value: str, literal: bool) -> None:
        value = self.clean(value, "a form field")
        name, equals, content = value.partition("=")
        if not equals or not name:
            self.notes.add("a malformed -F value was ignored")
            return
        if literal:
            self.form.append(FormField(name, value=content))
            return
        is_file = content[:1] in ("@", "<")
        head, attrs = _split_form_attrs(content[1:] if is_file else content)
        if is_file:
            self.add_file("--form", head, name)
            self.form.append(FormField(
                name, file=head, upload=content[0] == "@",
                content_type=attrs.get("type", ""), filename=attrs.get("filename", ""),
            ))
        else:
            self.form.append(FormField(
                name, value=head,
                content_type=attrs.get("type", ""), filename=attrs.get("filename", ""),
            ))

    # -- assembly -------------------------------------------------------- #

    def build(self, dialect: str) -> ParsedCurl:
        notes = self.notes
        if not self.urls:
            raise CurlParseError("the command has no URL")
        url = self.clean(self.urls[0], "the URL").strip()
        if not url:
            raise CurlParseError("the command has an empty URL")
        if len(self.urls) > 1:
            notes.add("more than one URL was given; only the first one is used")
        scheme = _SCHEME.match(url)
        if scheme is None:
            url = "http://" + url
            notes.add("the URL has no scheme; http:// was assumed, as curl does")
        elif scheme.group().lower() not in ("http://", "https://"):
            notes.add("the URL does not use http or https")
        if _URL_GLOB.search(url[:MAX_URL_CHARS]):
            notes.add("the URL contains curl globbing characters; they were kept literally")

        body: Optional[Union[str, bytes]] = self.data
        has_body = self.has_data
        if self.use_get and self.has_data:
            if self.data_files:
                notes.add("-G with file data: the file was not read, so it is missing from the query string")
            if self.data:
                base, hash_, fragment = url.partition("#")
                url = base + ("&" if "?" in base else "?") + self.clean(self.data, "the query string") + hash_ + fragment
            body, has_body = None, False

        if self.method is not None:
            method = self.method
        elif self.head:
            method = "HEAD"
        elif self.upload:
            method = "PUT"
        elif has_body or self.form:
            method = "POST"
        else:
            method = "GET"
        if self.head and has_body:
            notes.add("-I together with request data: curl refuses this combination")

        headers = list(self.headers)
        given = {name.lower() for name, _ in headers}
        dropped = {name.lower() for name in self.removed}

        def derive(name: str, value: Optional[str]) -> None:
            if value is not None and name.lower() not in given and name.lower() not in dropped:
                headers.append((name, value))
                given.add(name.lower())

        derive("User-Agent", self.user_agent)
        derive("Referer", self.referer)
        for cookie in self.cookie_strings:
            if "cookie" not in dropped:
                headers.append(("Cookie", cookie))
        if self.user is not None and self.password is not None:
            raw = f"{self.user}:{self.password}".encode("utf-8")
            derive("Authorization", "Basic " + base64.b64encode(raw).decode("ascii"))
        if self.bearer is not None:
            derive("Authorization", "Bearer " + self.bearer)
        if has_body and not self.form:
            derive("Content-Type", _JSON_CT if self.json else _FORM_CT)
        if self.json:
            derive("Accept", _JSON_CT)

        if self.form:
            kind = "multipart"
            notes.add("the multipart body is described by form fields and was not synthesised")
            if has_body:
                notes.add("-F together with -d: curl refuses this combination")
        elif self.upload or (has_body and self.data_files):
            kind = "binary-file-reference"
            notes.add("the body comes from a file that was recorded and not read")
        elif has_body:
            content_type = _header_value(headers, "content-type").lower()
            if self.json or "json" in content_type:
                kind = "json"
            elif not content_type or _FORM_CT in content_type:
                kind = "form"
            else:
                kind = "raw"
        else:
            kind = "none"

        if isinstance(body, str) and _ESCAPED_BYTES.search(body):
            body = body.encode("utf-8", "surrogateescape")

        cookies: list = []
        for name, value in headers:
            if name.lower() == "cookie":
                for piece in value.split(";")[:500]:
                    cname, _, cvalue = piece.strip().partition("=")
                    if cname:
                        cookies.append((cname, cvalue))

        return ParsedCurl(
            method=method,
            url=url,
            headers=tuple(headers),
            body=body,
            body_kind=kind,
            basic_auth_user=self.user,
            basic_auth_password=self.password,
            cookies=tuple(cookies),
            cookie_file=self.cookie_file,
            form=tuple(self.form),
            file_refs=tuple(self.file_refs),
            insecure=self.flags["insecure"],
            follow_redirects=self.flags["follow_redirects"],
            compressed=self.flags["compressed"],
            http_version=self.http_version,
            proxy=self.proxy,
            removed_headers=tuple(self.removed),
            extra_urls=tuple(self.clean(u, "a URL") for u in self.urls[1:]),
            dialect=dialect,
            warnings=tuple(notes.items),
        )


def _split_form_attrs(content: str) -> tuple:
    """Split ``value;type=...;filename=...`` into the value and its attributes."""
    pieces = content.split(";", 16)
    head = pieces[0]
    attrs: dict = {}
    last = ""
    for piece in pieces[1:]:
        key, equals, value = piece.strip().partition("=")
        if equals and key.lower() in _FORM_ATTRS:
            last = key.lower()
            attrs[last] = value.strip().strip('"')
        elif last:
            attrs[last] += ";" + piece       # e.g. type=text/html; charset=utf-8
        else:
            head += ";" + piece
    if len(head) >= 2 and head[0] == head[-1] == '"':
        head = head[1:-1]
    return head, attrs


def parse_curl(command: Any, *, shell: str = "auto") -> ParsedCurl:
    """Parse one curl command line into a :class:`ParsedCurl`.

    ``shell`` selects how the command line is read: ``"bash"``, ``"cmd"``,
    ``"powershell"`` or ``"auto"`` (see ``_detect_dialect`` for the rules; the
    choice is stored in ``ParsedCurl.dialect``). Raises :class:`CurlParseError`
    for anything that is not a single, well-formed curl command.
    """
    if shell not in _DIALECTS:
        raise CurlParseError(f"unknown shell {clip(shell, 30)!r}; expected one of {', '.join(_DIALECTS)}")
    if not isinstance(command, (str, bytes, bytearray)):
        raise CurlParseError("the command must be text")
    text = bound(command, MAX_COMMAND_CHARS + 1)
    if len(text) > MAX_COMMAND_CHARS:
        raise CurlParseError(f"the command is longer than {MAX_COMMAND_CHARS} characters")
    if "\x00" in text:
        raise CurlParseError("the command contains a NUL character")
    # A lone surrogate cannot be encoded later; a pasted carriage return acts as Enter.
    text = text.encode("utf-8", "replace").decode("utf-8")
    text = text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n").lstrip()
    if not text.strip():
        raise CurlParseError("the command is empty")
    dialect = _detect_dialect(text) if shell == "auto" else shell
    notes = _Notes()
    tokens = _SCANNERS[dialect](text, notes)
    if not tokens:
        raise CurlParseError("the command is empty")
    program = re.split(r"[\\/]", tokens[0])[-1].lower()
    if program not in ("curl", "curl.exe"):
        raise CurlParseError("the command does not start with curl")
    interpreter = _Interpreter(notes)
    interpreter.run(tokens)
    return interpreter.build(dialect)


# --------------------------------------------------------------------------- #
# Exporters
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class _Request:
    method: str
    url: str
    headers: tuple               # ordered (name, value) pairs
    body: Optional[Union[str, bytes]]


_URL_FORBIDDEN = re.compile("[\x00-\x20\x7f\ud800-\udfff]")
_HEADER_FORBIDDEN = re.compile("[\x00\r\n\ud800-\udfff]")
_LONE_SURROGATE = re.compile("[\ud800-\udfff]")


def _field_of(req: Any, name: str) -> Any:
    if isinstance(req, Mapping):
        return req.get(name)
    return getattr(req, name, None)


def _coerce(req: Any) -> _Request:
    """Validate a structured request and normalise it for the exporters."""
    if isinstance(req, ParsedCurl) and req.body_kind in ("multipart", "binary-file-reference"):
        raise CurlExportError(
            "this parsed command takes its body from form fields or files; "
            "supply the body explicitly to export it"
        )
    method = _field_of(req, "method") or "GET"
    url = _field_of(req, "url")
    if not isinstance(method, str) or not _TOKEN.fullmatch(method):
        raise CurlExportError("the method is not a valid HTTP token")
    if not isinstance(url, str) or not url:
        raise CurlExportError("the request has no URL")
    if len(url) > MAX_URL_CHARS:
        raise CurlExportError(f"the URL is longer than {MAX_URL_CHARS} characters")
    if _URL_FORBIDDEN.search(url):
        raise CurlExportError("the URL contains whitespace or control characters; percent-encode them")
    if url.startswith("-"):
        raise CurlExportError("the URL starts with '-' and would be read as an option")

    raw_headers = _field_of(req, "headers") or ()
    if isinstance(raw_headers, Mapping):
        raw_headers = raw_headers.items()
    headers = []
    try:
        for entry in raw_headers:
            name, value = entry
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                value = str(value)
            if not isinstance(name, str) or not _TOKEN.fullmatch(name):
                raise CurlExportError("a header name is not a valid HTTP token")
            if not isinstance(value, str):
                raise CurlExportError(f"the value of header {name} is not text")
            if _HEADER_FORBIDDEN.search(value):
                raise CurlExportError(f"the value of header {name} contains CR, LF, NUL or invalid text")
            headers.append((name, value.strip(" \t")))
            if len(headers) > MAX_EXPORT_HEADERS:
                raise CurlExportError(f"more than {MAX_EXPORT_HEADERS} headers")
    except (TypeError, ValueError) as exc:
        if isinstance(exc, CurlExportError):
            raise
        raise CurlExportError("headers must be a mapping or a sequence of (name, value) pairs") from None

    body = _field_of(req, "body")
    if isinstance(body, bytearray):
        body = bytes(body)
    if body is not None and not isinstance(body, (str, bytes)):
        raise CurlExportError("the body must be text, bytes or None")
    if body is not None and len(body) > MAX_EXPORT_BODY:
        raise CurlExportError(f"the body is longer than {MAX_EXPORT_BODY} characters")
    if isinstance(body, bytes):
        try:
            body = body.decode("utf-8")
        except UnicodeDecodeError:
            pass                         # stays bytes: a binary body
    elif isinstance(body, str) and _LONE_SURROGATE.search(body):
        raise CurlExportError("the body is not valid Unicode text; pass bytes for binary data")
    return _Request(method, url, tuple(headers), body)


def _prepare(req: Any, redact: bool) -> _Request:
    request = _coerce(req)
    if not redact:
        return request
    headers = tuple(
        (name, _redact_header_value(name, value, _named) if value and _is_sensitive_header(name) else value)
        for name, value in request.headers
    )
    body = request.body
    if isinstance(body, str):
        body = _redact_body(body, _header_value(request.headers, "content-type"))
    return _Request(request.method, _redact_url(request.url), headers, body)


def _text_body(request: _Request, target: str) -> Optional[str]:
    """The body as text, for targets that cannot carry arbitrary bytes."""
    if isinstance(request.body, bytes):
        raise CurlExportError(
            f"the body is binary and cannot be written as {target}; "
            "save it to a file and reference it (for curl: --data-binary @file)"
        )
    return request.body


def _has_header(request: _Request, name: str) -> bool:
    return any(key.lower() == name for key, _ in request.headers)


def _merged_headers(request: _Request, fold_case: bool = False) -> list:
    """Headers with repeated names joined, for targets that hold them in a map."""
    order: list = []
    values: dict = {}
    for name, value in request.headers:
        key = name.lower() if fold_case else name
        if key in values:
            joiner = "; " if name.lower() == "cookie" else ", "
            values[key] = (values[key][0], values[key][1] + joiner + value)
        else:
            values[key] = (name, value)
            order.append(key)
    return [values[key] for key in order]


# -- shell quoting ---------------------------------------------------------- #

# Characters that must not appear raw in a pasted bash command: control
# characters (a pasted tab triggers completion, ESC starts terminal sequences),
# bidirectional and line-separator controls, and bytes that are not UTF-8.
_SH_NEEDS_ANSI = re.compile(
    "[\x00-\x09\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\udc80-\udcff]"
)
_SH_ANSI_CHARS = re.compile(
    "[\\\\'!\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\udc80-\udcff]"
)
_SH_ANSI_NAMED = {"\\": "\\\\", "'": "\\'", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _sh_ansi_escape(match: "re.Match") -> str:
    char = match.group()
    if char in _SH_ANSI_NAMED:
        return _SH_ANSI_NAMED[char]
    code = ord(char)
    if 0xDC80 <= code <= 0xDCFF:
        return f"\\x{code - 0xDC00:02x}"
    return "".join(f"\\x{byte:02x}" for byte in char.encode("utf-8"))


def _sh_quote(value: str, single_line: bool = False) -> str:
    """Quote one argument for bash.

    Plain values use POSIX single quotes, which every sh-compatible shell and
    ``shlex`` read the same way. Values with control characters use bash's
    ``$'...'`` form so that nothing invisible reaches the terminal raw.
    """
    if "\x00" in value:
        raise CurlExportError("a NUL character cannot be passed on a command line; reference a file instead")
    if _SH_NEEDS_ANSI.search(value) or (single_line and "\n" in value):
        # "!" is escaped because history expansion does not understand \' inside $'...'.
        return "$'" + _SH_ANSI_CHARS.sub(_sh_ansi_escape, value) + "'"
    return "'" + value.replace("'", "'\\''") + "'"


_CMD_FORBIDDEN = re.compile("[\x00-\x09\x0b-\x1f\x7f]")
_CMD_META = re.compile(r'[()%!^"<>&|]')
_CMD_PERCENT = re.compile(r"%(?![\^\n]|\Z)")
_CRT_SPECIAL = re.compile(r'(\\+)(.?)|"', re.S)


def _crt_escape(match: "re.Match") -> str:
    run = match.group(1)
    if run is None:
        return '\\"'
    follower = match.group(2)
    if follower == '"':
        return run * 2 + '\\"'           # backslashes before a quote are doubled
    if follower == "":
        return run * 2                   # ... and so are those before the closing quote
    return run + follower


def _cmd_quote(value: str) -> str:
    """Quote one argument for an interactive cmd.exe prompt.

    The value is first quoted for the C runtime that builds curl's argv, then
    every cmd metacharacter (the quotes included) is caret-escaped, so cmd never
    enters its own quote mode and treats the whole argument as literal text.
    """
    bad = _CMD_FORBIDDEN.search(value)
    if bad is not None:
        raise CurlExportError(
            f"control character U+{ord(bad.group()):04X} cannot be passed on a cmd.exe "
            "command line; use the bash or PowerShell export"
        )
    inner = _CRT_SPECIAL.sub(_crt_escape, value)
    inner = _CMD_META.sub(lambda m: "^" + m.group(), inner)
    # cmd expands %NAME%, %NAME:~1% and %NAME:a=b% before it removes carets. A caret
    # right after each "%" makes any such name start with "^", which no variable does.
    inner = _CMD_PERCENT.sub("%^", inner)
    # Caret, line break, line break: the first break is swallowed, the second is kept.
    return '^"' + inner.replace("\n", "^\n\n") + '^"'


_PS_CONTROL = re.compile("[\x00-\x1f\x7f]")
_PS_SQ_CHARS = re.compile("[" + _PS_SQ + "]")
_PS_DQ_CHARS = re.compile("[\x00-\x1f\x7f`$" + _PS_DQ + "]")
_PS_NAMED = {
    "\x00": "`0", "\a": "`a", "\b": "`b", "\t": "`t", "\n": "`n",
    "\v": "`v", "\f": "`f", "\r": "`r",
}


def _ps_dq_escape(match: "re.Match") -> str:
    char = match.group()
    if char in _PS_NAMED:
        return _PS_NAMED[char]
    if ord(char) < 0x20 or ord(char) == 0x7F:
        raise CurlExportError(
            f"control character U+{ord(char):04X} has no escape in Windows PowerShell; "
            "use the bash export"
        )
    return "`" + char


def _ps_quote(value: str, native: bool = False) -> str:
    """A PowerShell string literal for ``value``.

    Single-quoted unless the value has control characters, which are written as
    backtick escapes inside double quotes so that a paste cannot alter them.
    """
    if native and "\x00" in value:
        raise CurlExportError("a NUL character cannot be passed on a command line; reference a file instead")
    if _PS_CONTROL.search(value):
        return '"' + _PS_DQ_CHARS.sub(_ps_dq_escape, value) + '"'
    return "'" + _PS_SQ_CHARS.sub(lambda m: m.group() * 2, value) + "'"


def _ps_native(value: str) -> str:
    return _ps_quote(value, native=True)


_BARE_METHOD = re.compile(r"[A-Za-z]{1,32}")
_CONTINUATIONS = {"bash": " \\\n  ", "cmd": " ^\n  ", "powershell": " `\n  "}


def to_curl(req: Any, *, shell: str = "bash", redact: bool = False, multiline: bool = True) -> str:
    """Write the request as a curl command for ``bash``, ``cmd`` or ``powershell``.

    The command reproduces exactly the given method, URL, headers and body:
    ``--data-raw`` keeps the body verbatim, and when the request has a body but
    no ``Content-Type`` header, curl's default one is switched off. With
    ``multiline=False`` the options are joined on one line (a value with line
    breaks still spans lines in cmd, which has no escape for them).

    The PowerShell form needs PowerShell 7.3 or later: older versions change
    embedded double quotes when they start ``curl.exe``.
    """
    if shell not in SHELLS:
        raise CurlExportError(f"unknown shell {clip(shell, 30)!r}; expected one of {', '.join(SHELLS)}")
    request = _prepare(req, redact)
    body = request.body
    if isinstance(body, bytes):
        if shell != "bash":
            _text_body(request, f"a {shell} command")
        body = body.decode("utf-8", "surrogateescape")
    if shell == "bash":
        def quote_arg(value: str) -> str:
            return _sh_quote(value, single_line=not multiline)
    else:
        quote_arg = _cmd_quote if shell == "cmd" else _ps_native

    first = ["curl.exe" if shell == "powershell" else "curl"]
    if request.method == "HEAD" and body is None:
        first.append("--head")           # -X HEAD would make curl wait for a body
    elif request.method != ("GET" if body is None else "POST"):
        bare = _BARE_METHOD.fullmatch(request.method)
        first += ["-X", request.method if bare else quote_arg(request.method)]
    first.append(quote_arg(request.url))
    lines = [" ".join(first)]
    for name, value in request.headers:
        lines.append("-H " + quote_arg(f"{name}: {value}" if value else f"{name};"))
    if body is not None:
        if not _has_header(request, "content-type"):
            lines.append("-H " + quote_arg("Content-Type:"))
        lines.append("--data-raw " + quote_arg(body))
    command = (_CONTINUATIONS[shell] if multiline else " ").join(lines)
    if shell == "cmd" and len(command) > CMD_LINE_LIMIT:
        raise CurlExportError(
            f"the command is longer than the {CMD_LINE_LIMIT} characters cmd.exe accepts; "
            "use the bash or PowerShell export"
        )
    return command


def to_httpie(req: Any, *, redact: bool = False, multiline: bool = True) -> str:
    """Write the request as an HTTPie command for bash (``--raw`` needs HTTPie 2.5+)."""
    request = _prepare(req, redact)
    body = _text_body(request, "an HTTPie command")
    if not _BARE_METHOD.fullmatch(request.method):
        # HTTPie takes a first argument with other characters for the URL.
        raise CurlExportError("HTTPie only accepts method names made of letters")

    def quote_arg(value: str) -> str:
        return _sh_quote(value, single_line=not multiline)

    lines = [f"http {request.method} {quote_arg(request.url)}"]
    for name, value in request.headers:
        if not value:
            item = f"{name};"
        elif value.startswith("="):
            item = f"{name}: {value}"    # "Name:=..." would be read as a JSON field
        else:
            item = f"{name}:{value}"
        lines.append(quote_arg(item))
    if body is not None:
        if not _has_header(request, "content-type"):
            lines.append(quote_arg("Content-Type:"))
        lines.append("--raw " + quote_arg(body))
    return (_CONTINUATIONS["bash"] if multiline else " ").join(lines)


def to_python_requests(req: Any, *, redact: bool = False) -> str:
    """Write the request as a Python script that uses the ``requests`` library."""
    request = _prepare(req, redact)
    lines = [
        "import requests",
        "",
        "response = requests.request(",
        f"    {request.method!r},",
        f"    {request.url!r},",
    ]
    headers = _merged_headers(request)
    if headers:
        lines.append("    headers={")
        lines.extend(f"        {name!r}: {value!r}," for name, value in headers)
        lines.append("    },")
    body = request.body
    if isinstance(body, bytes) or (isinstance(body, str) and body.isascii()):
        lines.append(f"    data={body!r},")
    elif body is not None:
        # requests would encode a text body as Latin-1; send UTF-8 explicitly.
        lines.append(f'    data={body!r}.encode("utf-8"),')
    lines += [
        "    allow_redirects=False,",
        "    timeout=30,",
        ")",
        "print(response.status_code)",
        "print(response.text)",
    ]
    return "\n".join(lines) + "\n"


_JS_UNSAFE = re.compile("[\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]")


def _js_string(value: str) -> str:
    """A JavaScript (and JSON) string literal with invisible characters escaped."""
    text = json.dumps(value, ensure_ascii=False)
    text = _JS_UNSAFE.sub(lambda m: f"\\u{ord(m.group()):04x}", text)
    return text.replace("</", "<\\/")      # never spell a closing tag such as </script>


def to_fetch_js(req: Any, *, redact: bool = False) -> str:
    """Write the request as a JavaScript ``fetch`` call.

    The options object is written as strict JSON unless the body is binary.
    Browsers drop some headers (``Cookie``, ``Host``, ``User-Agent`` ...) that
    Node.js sends.
    """
    request = _prepare(req, redact)
    options = [f'  "method": {_js_string(request.method)}']
    names = [name.lower() for name, _ in request.headers]
    if request.headers:
        if len(set(names)) == len(names):
            rows = [f"    {_js_string(n)}: {_js_string(v)}" for n, v in request.headers]
            options.append('  "headers": {\n' + ",\n".join(rows) + "\n  }")
        else:
            rows = [f"    [{_js_string(n)}, {_js_string(v)}]" for n, v in request.headers]
            options.append('  "headers": [\n' + ",\n".join(rows) + "\n  ]")
    body = request.body
    if isinstance(body, bytes):
        encoded = base64.b64encode(body).decode("ascii")
        options.append(f'  "body": Uint8Array.from(atob("{encoded}"), (c) => c.charCodeAt(0))')
    elif body is not None:
        options.append(f'  "body": {_js_string(body)}')
    options.append('  "redirect": "manual"')
    return f"fetch({_js_string(request.url)}, {{\n" + ",\n".join(options) + "\n});\n"


def _split_url(url: str) -> tuple:
    """(scheme, userinfo, host[:port], request target) of an absolute HTTP URL."""
    if _SCHEME.match(url) is None:
        url = "http://" + url
    try:
        parts = urlsplit(url)
    except ValueError:
        raise CurlExportError("the URL cannot be parsed") from None
    if parts.scheme.lower() not in ("http", "https"):
        raise CurlExportError("only http and https URLs can be written as a raw request")
    userinfo, _, host = parts.netloc.rpartition("@")
    if not host:
        raise CurlExportError("the URL has no host")
    target = (parts.path or "/") + ("?" + parts.query if parts.query else "")
    return parts.scheme.lower(), userinfo, host, target


def to_raw_http(req: Any, *, redact: bool = False, http_version: str = "HTTP/1.1") -> str:
    """Write the request as raw HTTP/1.x text with CRLF line endings.

    ``Host`` is taken from the URL and ``Content-Length`` is computed (UTF-8)
    when the request does not carry them. Credentials in the URL become a
    ``Basic`` ``Authorization`` header, as curl would send them.
    """
    if http_version not in ("HTTP/1.0", "HTTP/1.1"):
        raise CurlExportError("http_version must be HTTP/1.0 or HTTP/1.1")
    request = _prepare(req, redact)
    body = _text_body(request, "raw HTTP text")
    _, userinfo, host, target = _split_url(request.url)
    lines = [f"{request.method} {target} {http_version}"]
    if not _has_header(request, "host"):
        lines.append(f"Host: {host}")
    lines.extend(f"{name}: {value}" if value else f"{name}:" for name, value in request.headers)
    if userinfo and not _has_header(request, "authorization"):
        if redact:
            credentials = _placeholder("authorization")
        else:
            user, _, password = userinfo.partition(":")
            raw = f"{unquote(user)}:{unquote(password)}".encode("utf-8")
            credentials = base64.b64encode(raw).decode("ascii")
        lines.append(f"Authorization: Basic {credentials}")
    framed = _has_header(request, "content-length") or _has_header(request, "transfer-encoding")
    if body is not None and not framed:
        lines.append(f"Content-Length: {len(body.encode('utf-8'))}")
    return "\r\n".join(lines) + "\r\n\r\n" + (body or "")


_IWR_METHODS = {
    "GET": "Get", "HEAD": "Head", "POST": "Post", "PUT": "Put", "DELETE": "Delete",
    "TRACE": "Trace", "OPTIONS": "Options", "MERGE": "Merge", "PATCH": "Patch",
}


def to_powershell_iwr(req: Any, *, redact: bool = False, multiline: bool = True) -> str:
    """Write the request as a PowerShell ``Invoke-WebRequest`` call.

    Follows the shape of the browser "Copy as PowerShell" export so that it runs
    on Windows PowerShell 5.1 and PowerShell 7: ``Content-Type`` and
    ``User-Agent`` go to their own parameters, ``Content-Length`` and a ``Host``
    equal to the URL's host are left to the cmdlet, and a non-ASCII or binary
    body is passed as bytes. Methods outside the cmdlet's built-in list use
    ``-CustomMethod`` (PowerShell 6 or later).
    """
    request = _prepare(req, redact)
    url_host = ""
    try:
        url_host = _split_url(request.url)[2].lower()
    except CurlExportError:
        pass
    rows = []
    content_type = user_agent = None
    for name, value in _merged_headers(request, fold_case=True):
        low = name.lower()
        if low == "content-type":
            content_type = value
        elif low == "user-agent":
            user_agent = value
        elif low == "content-length" or (low == "host" and value.lower() == url_host):
            continue
        else:
            rows.append(f"{_ps_quote(name)} = {_ps_quote(value)}")

    lines = ["Invoke-WebRequest -UseBasicParsing -Uri " + _ps_quote(request.url)]
    method = _IWR_METHODS.get(request.method)
    lines.append(f"-Method {method}" if method else "-CustomMethod " + _ps_quote(request.method))
    if rows and multiline:
        lines.append("-Headers @{\n" + "".join(f"    {row}\n" for row in rows) + "  }")
    elif rows:
        lines.append("-Headers @{ " + "; ".join(rows) + " }")
    if content_type is not None:
        lines.append("-ContentType " + _ps_quote(content_type))
    if user_agent is not None:
        lines.append("-UserAgent " + _ps_quote(user_agent))
    body = request.body
    if isinstance(body, bytes):
        encoded = base64.b64encode(body).decode("ascii")
        lines.append(f"-Body ([System.Convert]::FromBase64String('{encoded}'))")
    elif body is not None and body.isascii():
        lines.append("-Body " + _ps_quote(body))
    elif body is not None:
        # Windows PowerShell 5.1 would send a text body as ISO-8859-1.
        lines.append(f"-Body ([System.Text.Encoding]::UTF8.GetBytes({_ps_quote(body)}))")
    lines.append("-MaximumRedirection 0")
    return (_CONTINUATIONS["powershell"] if multiline else " ").join(lines)
