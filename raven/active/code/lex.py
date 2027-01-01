"""Tokens of PHP and JavaScript/TypeScript (with JSX) for the parsers of this package.

Strings with code in them keep that code as token lists of their own, so that ``"id=$_GET[id]"`` and
``\\`id=${req.query.id}\\``` are read as string building. Broken input gives odd tokens, never an exception; one pass,
linear in the size of the text.
"""
from __future__ import annotations

import re

TICK = "\0shell"                     # first part of a PHP `command`
MAX_NEST = 40                       # strings inside code inside strings ...
_BLOCK = r"/\*(?:[^*]|\*(?!/))*+(?:\*/)?"
_DQ, _SQ = r'"(?:[^"\\]|\\[\s\S])*+"?', r"'(?:[^'\\]|\\[\s\S])*+'?"

_JS = re.compile(r"(?P<ws>[^\S\n]++)|(?P<nl>\n)|(?P<com>//[^\n]*+|" + _BLOCK + r"|<!--[^\n]*+|\A#![^\n]*+)|(?P<id>#?(?:[^\W\d]|\$)[\w$]*+)"
                 r"|(?P<num>0[xXbBoO][\da-fA-F_]++n?|(?:\d[\d_]*+(?:\.[\d_]*+)?|\.\d[\d_]*+)(?:[eE][+-]?\d++)?n?)"
                 r"|(?P<str>\"(?:[^\"\\\n]|\\[\s\S])*+\"?|'(?:[^'\\\n]|\\[\s\S])*+'?)|(?P<tpl>`)"
                 r"|(?P<op>\.\.\.|===|!==|\*\*=|&&=|\|\|=|\?\?=|=>|==|!=|<=|>=|&&|\|\||\?\?|\?\.(?!\d)|\+\+|--|\+=|-=|\*=|/=|%=|&=|\|=|\^=|<<=?|\*\*|[\s\S])")
_PHP = re.compile(r"(?P<ws>[^\S\n]++)|(?P<nl>\n)|(?P<com>//(?:[^\n?]|\?(?!>))*+|#(?!\[)(?:[^\n?]|\?(?!>))*+|" + _BLOCK + r")|(?P<end>\?>\n?)"
                  r"|(?P<here><<<[ \t]*+(?P<q>[\"']?)(?P<word>\w++)(?P=q)[^\n]*+\n)|(?P<var>\$[^\W\d]\w*+)|(?P<id>\\?[^\W\d]\w*+(?:\\\w++)*+)"
                  r"|(?P<num>0[xXbB][\da-fA-F_]++|(?:\d[\d_]*+(?:\.(?!\.)[\d_]*+)?|\.\d[\d_]*+)(?:[eE][+-]?\d++)?)|(?P<str>" + _DQ + "|" + _SQ + r")|(?P<tick>`(?:[^`\\]|\\[\s\S])*+`?)"
                  r"|(?P<cast>\((?:[ \t]*+)(?:int|integer|bool|boolean|float|double|real|string|array|object|unset|binary)[ \t]*+\))"
                  r"|(?P<op>\#\[|\.\.\.|<=>|===|!==|\*\*=|\?\?=|<<=|>>=|=>|->|\?->|::|==|!=|<>|<=|>=|&&|\|\||\?\?|\+\+|--|\+=|-=|\*=|/=|\.=|%=|&=|\|=|\^=|<<|>>|\*\*|[\s\S])", re.I)
_ESC = re.compile(r"\\(u\{[\da-fA-F]{1,6}\}|u[\da-fA-F]{4}|x[\da-fA-F]{1,2}|\r\n|[\s\S])")
_CTRL = {"n": "\n", "t": "\t", "r": "\r", "\n": "", "\r\n": "", "0": "\0", "v": "\v", "f": "\f", "b": "\b", "e": "\x1b"}
# After one of these words a slash starts a regular expression and a "<" an element.
_BEFORE_VALUE = frozenset("return typeof case in of delete void throw new else do instanceof yield await default".split())
_PHP_SIMPLE = re.compile(r"\$([^\W\d]\w*+)(?:\[(?:'([^'\]\n]*)'|\"([^\"\]\n]*)\"|(-?\w+)|(\$\w+))\]|(\??->)([^\W\d]\w*+))?")


class Tokens:
    """``k`` kind, ``t`` text, ``line``, ``nl`` (a line break stands before it), ``m`` the matching bracket or -1,
    ``val`` the parts of a string with code, or a parsed element. Kinds: i name, v PHP variable, s string, d string with code,
    n number, r regular expression, x element, h PHP page text, c PHP cast, p other, and "" at the end."""

    __slots__ = ("k", "t", "line", "nl", "m", "val", "n")

    def __init__(self):
        self.k, self.t, self.line, self.nl, self.val = [], [], [], [], {}

    def add(self, k, t, line, nl, val=None):
        if val is not None:
            self.val[len(self.t)] = val
        self.k.append(k)
        self.t.append(t)
        self.line.append(line)
        self.nl.append(nl)

    def close(self, line):
        self.n = len(self.t)
        for _ in range(6):
            self.add("", "", line, True)
        self.m = [-1] * len(self.t)
        stack = []
        want = {")": "(", "]": "[", "}": "{"}
        for i in range(self.n):
            if self.k[i] != "p":
                continue
            x = self.t[i]
            if x in "([{" or x == "#[":
                stack.append(i)
            elif x in want:
                for j in range(len(stack) - 1, max(-1, len(stack) - 60), -1):        # a stray closer does not unwind everything
                    if self.t[stack[j]][-1] == want[x]:
                        self.m[i], self.m[stack[j]] = stack[j], i
                        del stack[j:]
                        break
        return self


def unescape(s: str, quote: str = '"', php: bool = False) -> str:
    if "\\" not in s:
        return s
    if php and quote == "'":
        return re.sub(r"\\([\\'])", r"\1", s)

    def swap(m):
        x = m[1]
        if x[0] in "ux" and len(x) > 1:
            try:
                return chr(int(x[1:].strip("{}"), 16))
            except (ValueError, OverflowError):
                return ""
        return _CTRL.get(x, "\\" + x if php and x not in '"\\$`' else x)
    return _ESC.sub(swap, s)


def javascript(text: str, jsx: bool = True, line: int = 1, depth: int = 0) -> Tokens:
    out = Tokens()
    _Js(text, jsx, depth).run(out, 0, line, None)
    return out


class _Unclosed(Exception):
    """An element without an end: it was no element, or the file is cut off."""


class _Js:
    def __init__(self, text, jsx, depth):
        self.text, self.jsx, self.depth = text, jsx, depth
        self.elements = 0                          # elements around the current place
        self.no_element: set = set()               # places already tried, so that an unclosed tag is not read again at each level

    def run(self, out: Tokens, pos: int, line: int, stop):
        """Tokens from ``pos``; with ``stop`` ("}") up to the bracket that closes this piece. Returns ``(end, line)``."""
        text, n, match = self.text, len(self.text), _JS.match
        nl, level = True, 0
        while pos < n:
            mo = match(text, pos)
            kind, tok, end = mo.lastgroup, mo[0], mo.end()
            if kind == "ws":
                pos = end
                continue
            if kind == "nl":
                nl, line, pos = True, line + 1, end
                continue
            if kind == "com":
                c = tok.count("\n")
                nl, line, pos = nl or c > 0, line + c, end
                continue
            if kind == "id":
                out.add("i", tok, line, nl)
            elif kind == "num":
                out.add("n", tok, line, nl)
            elif kind == "str":
                out.add("s", unescape(tok[1:-1] if len(tok) > 1 and tok[-1] == tok[0] else tok[1:]), line, nl)
                line += tok.count("\n")
            elif kind == "tpl":
                first = line
                parts, end, line = self._template(end, line)
                if any(not isinstance(p, str) for p in parts):
                    out.add("d", "", first, nl, parts)
                else:
                    out.add("s", "".join(parts), first, nl)
                    out.val[len(out.t) - 1] = "`"
            else:
                value = self._value_here(out)
                if tok[0] == "/" and value:
                    m = _REGEX.match(text, pos)
                    if m:
                        out.add("r", m[1], line, nl)
                        pos, nl = m.end(), False
                        continue
                if tok == "<" and value and self.jsx and self.depth < MAX_NEST and pos not in self.no_element:
                    outer, self.elements = self.elements, self.elements + 1
                    try:
                        got = self._element(pos, line)
                    except _Unclosed:
                        if outer:                           # the outer element has no end either: give up on it as a whole
                            raise
                        got = None
                    finally:
                        self.elements = outer
                    if got:
                        out.add("x", "", line, nl, got[0])
                        pos, line, nl = got[1], got[2], False
                        continue
                    self.no_element.add(pos)
                    self.jsx = len(self.no_element) < 8      # a damaged file, or one that is not JSX
                if stop:
                    if tok == "{":
                        level += 1
                    elif tok == "}":
                        if level == 0:
                            out.close(line)
                            return end, line
                        level -= 1
                out.add("p", tok, line, nl)
            nl, pos = False, end
        out.close(line)
        return n, line

    def _value_here(self, out) -> bool:
        if not out.t:
            return True
        k, t = out.k[-1], out.t[-1]
        if k == "i":
            return t in _BEFORE_VALUE
        return k == "p" and t not in (")", "]", "}", "++", "--") or t == "}" and out.nl[-1]

    def _sub(self, pos, line):
        """Tokens of code up to its closing brace: ``(Tokens, end, line)``."""
        sub = Tokens()
        self.depth += 1
        try:
            if self.depth > MAX_NEST:
                end = self.text.find("}", pos)
                end = end + 1 if end >= 0 else len(self.text)
                sub.close(line)
                return sub, end, line + self.text.count("\n", pos, end)
            end, line = self.run(sub, pos, line, "}")
            return sub, end, line
        finally:
            self.depth -= 1

    def _template(self, pos, line):
        text, parts, rx = self.text, [], _TPL
        while True:
            m = rx.match(text, pos)
            if m[0]:
                parts.append(unescape(m[0]))
                line += m[0].count("\n")
            pos = m.end()
            if pos >= len(text) or text[pos] == "`":
                return parts, pos + 1, line
            sub, pos, line = self._sub(pos + 2, line)
            parts.append(sub)

    def _element(self, pos, line, level=0):
        """A JSX element at ``<``: ``((tag, attributes, children), end, line)``, or None when it is none."""
        text, n = self.text, len(self.text)
        m = _TAG.match(text, pos)
        if not m or level > 200:
            return None
        tag = m[1] or ""
        pos = m.end()
        attrs, children = [], []
        if tag and text[pos:pos + 1] not in (" ", "\t", "\n", "\r", ">", "/", "<"):
            return None
        if tag and text[pos:pos + 1] == "<":                  # <Table<Row> ...>
            e = text.find(">", pos)
            pos = e + 1 if e >= 0 else n
        while pos < n and (tag or text[pos - 1] != ">"):
            m = _JSX_WS.match(text, pos)
            line += m[0].count("\n")
            pos = m.end()
            if text.startswith("/>", pos):
                return (tag, attrs, children), pos + 2, line
            c = text[pos:pos + 1]
            if c == ">":
                pos += 1
                break
            if c == "{":
                sub, pos, line = self._sub(pos + 1, line)
                attrs.append(("", sub))
                continue
            m = _ATTR.match(text, pos)
            if not m:
                return None                                  # a comparison or a type parameter after all
            name, pos = m[1], m.end()
            if text[pos:pos + 1] != "=":
                if text[pos:pos + 1] in (",",) or name == "extends":
                    return None
                attrs.append((name, True))
                continue
            pos = _JSX_WS.match(text, pos + 1).end()
            c = text[pos:pos + 1]
            if c in ("'", '"') and c:
                e = text.find(c, pos + 1)
                e = e if e >= 0 else n
                attrs.append((name, text[pos + 1:e]))
                line += text.count("\n", pos, e)
                pos = e + 1
            elif c == "{":
                sub, pos, line = self._sub(pos + 1, line)
                attrs.append((name, sub))
            elif c == "<" and (got := self._element(pos, line, level + 1)):
                attrs.append((name, got[0]))
                pos, line = got[1], got[2]
            else:
                return None
        while pos < n:
            m = _JSX_TEXT.match(text, pos)
            if m[0]:
                line += m[0].count("\n")
                if m[0].strip():
                    children.append(m[0])
                pos = m.end()
            if text.startswith("</", pos):
                e = text.find(">", pos)
                return (tag, attrs, children), (e + 1 if e >= 0 else n), line
            c = text[pos:pos + 1]
            if c == "{":
                sub, pos, line = self._sub(pos + 1, line)
                children.append(sub)
            elif c == "<":
                got = self._element(pos, line, level + 1)
                if not got:
                    raise _Unclosed
                children.append(got[0])
                pos, line = got[1], got[2]
            else:
                pos += 1
        raise _Unclosed


_TPL = re.compile(r"(?:[^`\\$]|\\[\s\S]|\$(?!\{))*+")
_REGEX = re.compile(r"/((?:[^/\\\[\n]|\\[^\n]|\[(?:[^\]\\\n]|\\[^\n])*+\])++)/[a-z]*")
_TAG = re.compile(r"<(?:([A-Za-z_$][\w$]*(?:[.:-][\w$]+)*)|\s*>)")
_ATTR = re.compile(r"([A-Za-z_$@][\w$.:-]*)")
_JSX_WS = re.compile(r"(?:\s|/\*(?:[^*]|\*(?!/))*+\*/|//[^\n]*)*+")
_JSX_TEXT = re.compile(r"[^<{]*+")


# ── PHP ──────────────────────────────────────────────────────────────────────

_OPEN = re.compile(r"<\?(?:php\b|=)", re.I)


def php(text: str, line: int = 1, inside: bool = False, depth: int = 0) -> Tokens:
    """``inside``: the text is code already, not a page with ``<?php`` in it."""
    out, pos, n, nl = Tokens(), 0, len(text), True
    match = _PHP.match

    def page(pos, line):
        """Page text up to the next opening tag."""
        m = _OPEN.search(text, pos)
        end = m.start() if m else n
        if text[pos:end].strip():
            out.add("h", text[pos:end][-400:] if end - pos > 400 else text[pos:end], line, True)
        line += text.count("\n", pos, end)
        if m and m[0].endswith("="):
            out.add("i", "echo", line, True)
        return (m.end() if m else n), line

    if not inside:
        pos, line = page(0, line)
    while pos < n:
        mo = match(text, pos)
        kind, tok, end = mo.lastgroup, mo[0], mo.end()
        if kind == "ws":
            pos = end
            continue
        if kind == "nl":
            nl, line, pos = True, line + 1, end
            continue
        if kind == "com":
            line, pos = line + tok.count("\n"), end
            continue
        if kind == "end":
            out.add("p", ";", line, nl)
            pos, line = page(end, line + tok.count("\n"))
            nl = True
            continue
        if kind == "var":
            out.add("v", tok, line, nl)
        elif kind == "id":
            out.add("i", tok, line, nl)
        elif kind == "num":
            out.add("n", tok, line, nl)
        elif kind == "cast":
            out.add("c", tok[1:-1].strip().lower(), line, nl)
        elif kind in ("str", "tick"):
            if tok[0] == '"' and "{$" in tok:                 # code in the string may hold quotes of its own
                end = _quoted_end(text, pos)
                tok = text[pos:end]
            body = tok[1:-1] if len(tok) > 1 and tok[-1] == tok[0] else tok[1:]
            _php_string(out, body, tok[0], line, nl, depth)
            line += tok.count("\n")
        elif mo["word"] is not None:
            m = re.compile(r"^([ \t]*)" + re.escape(mo["word"]) + r"\b", re.M).search(text, end)
            stop = m.start() if m else n
            _php_string(out, text[end:max(end, stop - 1)], "'" if mo["q"] == "'" else "<", line + 1, nl, depth)
            end = m.end() if m else n
            line += text.count("\n", pos, end)
        else:
            out.add("p", tok, line, nl)
        nl, pos = False, end
    out.close(line)
    return out


def _php_string(out, body, quote, line, nl, depth):
    if quote == "'" or "$" not in body:
        text = unescape(body, quote, True) if quote != "`" else body
        out.add("s" if quote != "`" else "d", text, line, nl, None if quote != "`" else [TICK, body])
        return
    parts, at, pos, n, here = [TICK] if quote == "`" else [], 0, 0, len(body), line
    while depth < 8:
        pos = body.find("$", pos)
        if pos < 0:
            break
        j = pos
        while j and body[j - 1] == "\\":
            j -= 1
        if (pos - j) % 2:
            pos += 1
            continue
        code = None
        start, end = pos, pos
        if pos > at - 1 and body[pos - 1:pos] == "{" and pos:
            end = _balanced(body, pos - 1)
            code, start = body[pos:end - 1], pos - 1
        elif body[pos + 1:pos + 2] == "{":
            end = _balanced(body, pos + 1)
            code = "$" + body[pos + 2:end - 1]
        elif m := _PHP_SIMPLE.match(body, pos):
            end = m.end()
            key = m[2] if m[2] is not None else m[3] if m[3] is not None else m[4]
            code = f"${m[1]}" + (f"[{m[5]}]" if m[5] else f"['{key}']" if key is not None else f"->{m[7]}" if m[7] else "")
        if code is None:
            pos += 1
            continue
        parts.append(unescape(body[at:start], quote, True))
        parts.append(php(code, line + body.count("\n", 0, start), True, depth + 1))
        at = pos = end
    if len(parts) > (quote == "`"):
        parts.append(unescape(body[at:], quote, True))
        out.add("d", "", here, nl, parts)
    elif quote == "`":
        out.add("d", "", here, nl, [TICK, body])
    else:
        out.add("s", unescape(body, quote, True), here, nl)


_IN_CODE = re.compile(r"'(?:[^'\\]|\\[\s\S])*+'|\"(?:[^\"\\]|\\[\s\S])*+\"|[{}]")
_IN_DQ = re.compile(r"\\[\s\S]|\"|\{\$")


def _balanced(s, i):
    """Index after the brace that closes the one at ``i``; past the end when there is none."""
    depth = 0
    for m in _IN_CODE.finditer(s, i):
        depth += (m[0] == "{") - (m[0] == "}")
        if not depth:
            return m.end()
    return len(s) + 1


def _quoted_end(text, pos):
    """Index after the double-quoted string that starts at ``pos``."""
    at, n = pos + 1, len(text)
    while m := _IN_DQ.search(text, at):
        if m[0] == '"':
            return m.end()
        at = min(_balanced(text, m.start()), n) if m[0] == "{$" else m.end()
    return n
