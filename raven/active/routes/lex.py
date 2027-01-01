"""Tokens of the supported languages: comments dropped, strings decoded, brackets matched.

Not a compiler front end. It knows just enough of each language that a route inside a comment or a
string is never seen as code. One forward pass, linear in the size of the file; broken code gives
odd tokens, never an exception.
"""
from __future__ import annotations

import re
from bisect import bisect_right

LANGS = ("js", "py", "rb", "php", "java", "cs", "go", "rs")

_OPEN = {"(": ")", "[": "]", "{": "}", "#[": "]"}
_CLOSE = {")": "(", "]": "[", "}": "{"}
_DQ, _SQ = r'"(?:[^"\\\n]|\\[\s\S])*+"?', r"'(?:[^'\\\n]|\\[\s\S])*+'?"
_BLOCK = r"/\*(?:[^*]|\*(?!/))*+(?:\*/)?"
_OPS = r"=>|->|::|\?\.|\.\.\.?|:=|\+=|===?|!==?|&&|\|\||\?\?|<<|[^\s]"
_TAIL = r"|(?P<num>\d[\w.]*+)|(?P<op>" + _OPS + ")"
_WS = r"(?P<ws>[^\S\n]++|\\\r?\n)|(?P<nl>\n)|"

_RX = {k: re.compile(_WS + v + _TAIL) for k, v in {
    "js": rf"(?P<com>//[^\n]*|{_BLOCK})|(?P<interp>`)|(?P<str>{_DQ}|{_SQ})|(?P<id>\#?[^\W\d][\w$]*+|\$[\w$]*+)",
    "py": r"(?P<com>#[^\n]*)|(?P<str>(?:[rRbBuUfF]{1,2})?(?:\"\"\"(?:[^\"\\]|\\[\s\S]|\"(?!\"\"))*+(?:\"\"\")?|'''(?:[^'\\]|\\[\s\S]|'(?!''))*+(?:''')?|"
          + _DQ + "|" + _SQ + r"))|(?P<id>[^\W\d]\w*+)",
    "rb": r"(?P<com>\#[^\n]*|(?<![^\n])=begin\b(?:[^\n]|\n(?!=end\b))*+(?:\n=end[^\n]*)?|(?<![^\n])__END__(?![^\n])[\s\S]*)|(?P<here><<[~-]?[\"'`]?[A-Za-z_]\w*[\"'`]?)"
          r"|(?P<words>%[wWiI][\[({<|!/])|(?P<interp>\")|(?P<str>" + _SQ + r")|(?P<sym>(?<!:):(?:[A-Za-z_]\w*[?!=]?(?!:)|\"[^\"\n]*\"))|(?P<id>[$@]{0,2}[^\W\d]\w*+[?!]?(?!=[^=>~]))|(?P<id2>[$@]{0,2}[^\W\d]\w*+)",
    "php": rf"(?P<com>//(?:[^\n?]|\?(?!>))*|\#(?!\[)(?:[^\n?]|\?(?!>))*|{_BLOCK})|(?P<close>\?>)|(?P<here><<<[ \t]*[\"']?\w+[\"']?)"
           rf"|(?P<str>\"(?:[^\"\\]|\\[\s\S])*+\"?|'(?:[^'\\]|\\[\s\S])*+'?)|(?P<id>\$\w+|\\?[^\W\d]\w*+(?:\\\w+)*+)|(?P<attr>\#\[)",
    "java": rf"(?P<com>//[^\n]*|{_BLOCK})|(?P<str>\"\"\"(?:[^\"\\]|\\[\s\S]|\"(?!\"\"))*+(?:\"\"\")?|{_DQ}|{_SQ})|(?P<id>[^\W\d][\w$]*+)",
    "cs": rf"(?P<com>//[^\n]*|{_BLOCK})|(?P<str>\$*\"\"\"(?:[^\"]|\"(?!\"\"))*+(?:\"\"\")?|(?:\$@|@\$|@)\"(?:[^\"]|\"\")*+\"?|\$?{_DQ}|{_SQ})|(?P<id>@?[^\W\d]\w*+)",
    "go": rf"(?P<com>//[^\n]*|{_BLOCK})|(?P<str>{_DQ}|`[^`]*+`?|{_SQ})|(?P<id>[^\W\d]\w*+)",
    "rs": rf"(?P<com>//[^\n]*)|(?P<nest>/\*)|(?P<str>b?r\"[^\"]*+\"?|b?\"(?:[^\"\\]|\\[\s\S])*+\"?|'(?:[^'\\\n]|\\[^\n][^'\n]{{0,10}})')|(?P<raw>b?r\#+\")|(?P<id>'?(?:r\#)?[^\W\d]\w*+)",
}.items()}

_ESC = re.compile(r"\\([\s\S])")
_CTRL = {"n": "\n", "t": "\t", "r": "\r", "\n": ""}
_IN_STR = re.compile(r"[\\\"'`{}]|\$\{|#\{")
_LINE_WORD = re.compile(r"(?<![^\n])([ \t]*+)(\w++)")
_PHP_VAR = re.compile(r"\{(\$[^}\n]{1,200})\}|\$\{(\w{1,200})\}|(\$\w{1,200})")
_KT_VAR = re.compile(r"\$\{([^}\n]{1,200})\}|\$([A-Za-z_]\w{0,200})")
# After one of these a slash starts a regular expression, not a division.
_REGEX_AFTER = frozenset("return typeof case in of delete void throw new else do and or not if unless when while".split())
_RB_OPEN = frozenset("do def class module case begin if unless while until for".split())
MAX_MISSED_HEREDOCS = 20


def unescape(s: str) -> str:
    return _ESC.sub(lambda m: _CTRL.get(m[1], m[1]), s) if "\\" in s else s


def _braces(body: str) -> list:
    """Parts of a Python f-string or C# interpolated string: ``("s", text)`` and ``("e", expression)``."""
    parts, lit, i, n = [], [], 0, len(body)
    while i < n:
        c = body[i]
        if c in "{}" and body[i:i + 2] == c * 2:
            lit.append(c)
            i += 2
        elif c == "{":
            j, depth = i + 1, 1
            while j < n and depth:
                depth += (body[j] == "{") - (body[j] == "}")
                j += 1
            parts += [("s", "".join(lit)), ("e", re.split(r"[:!]", body[i + 1:j - 1 if not depth else j], maxsplit=1)[0].strip())]
            lit = []
            i = j
        else:
            j = i + 1
            while j < n and body[j] not in "{}":
                j += 1
            lit.append(body[i:j])
            i = j
    return parts + [("s", "".join(lit))]


def _by_regex(body: str, rx) -> list:
    parts, at = [], 0
    for m in rx.finditer(body):
        parts += [("s", unescape(body[at:m.start()])), ("e", next(g for g in m.groups() if g))]
        at = m.end()
    return parts + [("s", unescape(body[at:]))]


def _interpolated(text: str, pos: int, quote: str, opener: str) -> tuple:
    """End offset and parts of a string that starts after ``pos`` and may hold nested code with strings."""
    stack, parts, start, n = [quote], [], pos, len(text)
    while stack:
        m = _IN_STR.search(text, pos)
        if not m:
            return n, parts + [("s", unescape(text[start:n]))]
        c, pos = m[0], m.end()
        top = stack[-1]
        if top == "}":                             # inside ${ ... }
            if c == "}":
                stack.pop()
                if len(stack) == 1:
                    parts.append(("e", text[start:m.start()].strip()))
                    start = pos
            elif c in "\"'`":
                stack.append(c)
            elif c != "\\":
                stack.append("}")
        elif c == "\\":
            pos += 1
        elif c == top:
            stack.pop()
            if not stack:
                parts.append(("s", unescape(text[start:m.start()])))
        elif c == opener and top != "'" and (opener == "#{" or top == "`"):
            if len(stack) == 1:
                parts.append(("s", unescape(text[start:m.start()])))
                start = pos
            stack.append("}")
    return pos, parts


class Src:
    """One file as tokens. ``t`` text, ``k`` kind (i identifier, s string, d string with code in it, y symbol,
    r regular expression, n number, p other), ``m`` index of the matching bracket or -1, ``up`` index of the
    enclosing open bracket or -1, ``first`` token starts a line. Index ``n`` and beyond is an empty token."""

    def __init__(self, name: str, text: str, lang: str):
        self.name, self.text, self.lang = name, text, lang
        self.t: list = []
        self.k: list = []
        self.pos: list = []
        self.first: list = []
        self.parts: dict = {}
        self._nl = [m.start() for m in re.finditer("\n", text)]
        self._lex()
        self.n = len(self.t)
        for _ in range(40):                        # so that looking a few tokens back or ahead needs no check
            self._add("", "p", len(text), True)
        self.m = [-1] * len(self.t)
        self._loose: dict = {}
        self.up = [-1] * len(self.t)
        self._says: dict = {}
        self._match()

    def says(self, word: str) -> bool:
        """Does the file hold this lower-case word, in any case? Searched once: this is asked for single tokens."""
        if word not in self._says:
            self._says[word] = word in self.text.lower()
        return self._says[word]

    def _add(self, t, k, pos, first):
        self.t.append(t)
        self.k.append(k)
        self.pos.append(pos)
        self.first.append(first)

    def line(self, i: int) -> int:
        return bisect_right(self._nl, self.pos[i] - 1) + 1

    def col(self, i: int) -> int:
        line = self.line(i)
        return self.pos[i] - (self._nl[line - 2] + 1 if line > 1 else 0)

    def raw(self, a: int, b: int, limit: int = 120) -> str:
        """Source text of tokens ``a`` to ``b`` (exclusive), on one line."""
        if b <= a:
            return ""
        end = self.pos[b] if b < self.n else len(self.text)
        end = min(end, self.pos[a] + limit * 4)
        if b - a == 1 and self.k[a] in "ip":
            return self.t[a][:limit]
        return " ".join(self.text[self.pos[a]:end].split())[:limit].rstrip(" ,;")

    # ── tokens ───────────────────────────────────────────────────────────────

    def _string(self, tok: str) -> None:
        lang, parts = self.lang, None
        if lang == "py":
            q = re.match(r"[a-zA-Z]*", tok)[0]
            body, flags = tok[len(q):], q.lower()
            w = 3 if body[:3] in ('"""', "'''") else 1
            body = body[w:-w] if body.endswith(body[:w]) and len(body) >= 2 * w else body[w:]
            if "f" in flags:
                parts = _braces(body)
            elif "r" not in flags:
                body = unescape(body) if "\\" in body else body
        elif lang == "cs":
            head = tok[:tok.index('"')] if '"' in tok[:6] else ""
            body = tok[len(head):]
            w = 3 if body.startswith('"""') else 1
            body = body[w:-w] if len(body) >= 2 * w else body[w:]
            body = body.replace('""', '"') if "@" in head else unescape(body) if w == 1 else body
            if "$" in head:
                parts = _braces(body)
        elif lang == "rs":
            at = tok.find('"')
            body = tok.strip("'") if at < 0 else tok[at + 1:].removesuffix('"')
            body = body if "r" in tok[:max(at, 0)] else unescape(body)
        else:
            q = tok[0]
            w = 3 if lang == "java" and tok.startswith('"""') else 1
            body = tok[w:-w] if len(tok) >= 2 * w and tok.endswith(q) else tok[w:]
            if lang in ("php", "java") and q == '"' and "$" in body:
                parts = _by_regex(body, _PHP_VAR if lang == "php" else _KT_VAR)
            elif q != "`":
                body = unescape(body)
        self._emit_string(body, parts)

    def _emit_string(self, body, parts):
        if parts is not None and any(k == "e" for k, _ in parts):
            self.parts[len(self.t)] = parts
            self._add("", "d", self._at, self._fresh)
        else:
            self._add("".join(p for _, p in parts) if parts is not None else body, "s", self._at, self._fresh)

    def _lex(self) -> None:
        text, lang = self.text, self.lang
        match, n = _RX[lang].match, len(text)
        pos, self._fresh, depth = 0, True, 0
        heredocs, missed = [], 0
        t, k = self.t, self.k
        if lang == "php":
            pos = self._php_open(0)
        while pos < n:
            mo = match(text, pos)
            kind, end = mo.lastgroup, mo.end()
            self._at = pos
            if kind == "nl":
                pos = end
                for word, loose in heredocs:
                    got = next((g for g in _LINE_WORD.finditer(text, pos) if g[2] == word and (loose or not g[1])), None) if missed < MAX_MISSED_HEREDOCS else None
                    if got:
                        pos = got.end()
                    else:
                        missed += 1
                heredocs = []
                if not (lang == "py" and depth > 0):
                    self._fresh = True
                continue
            if kind in ("ws", "com"):
                pos = end
                continue
            tok = mo[0]
            if kind in ("id", "id2"):
                self._add(tok.lstrip("@") if lang == "cs" else tok.lstrip("\\") if lang == "php" else tok.removeprefix("r#") if lang == "rs" else tok, "i", pos, self._fresh)
            elif kind == "str":
                self._string(tok)
            elif kind == "interp":
                end, parts = _interpolated(text, end, tok, "${" if lang == "js" else "#{")
                self._emit_string("", parts)
            elif kind == "sym":
                self._add(tok[1:].strip('"'), "y", pos, self._fresh)
            elif kind == "here":
                word = re.search(r"\w+", tok)[0]
                if lang == "php" or tok[2] in "~-" or word.isupper():
                    heredocs.append((word, lang == "php" or tok[2] in "~-"))
                    self._add("", "s", pos, self._fresh)
                else:
                    end = pos + 2
                    self._add("<<", "p", pos, self._fresh)
            elif kind == "words":
                shut = {"[": "]", "(": ")", "{": "}", "<": ">"}.get(tok[-1], tok[-1])
                stop = text.find(shut, end, end + 20_000)
                stop = stop if stop >= 0 else end
                self._add("[", "p", pos, self._fresh)
                for w in text[end:stop].split():
                    self._add(w, "y" if tok[1] in "iI" else "s", pos, False)
                    self._add(",", "p", pos, False)
                self._add("]", "p", stop, False)
                end = stop + 1
            elif kind == "nest":
                level, rx = 1, re.compile(r"/\*|\*/")
                while level:
                    m = rx.search(text, end)
                    if not m:
                        end = n
                        break
                    level, end = level + (1 if m[0] == "/*" else -1), m.end()
                pos = end
                continue
            elif kind == "raw":
                stop = text.find('"' + "#" * tok.count("#"), end)
                stop = stop if stop >= 0 else n
                self._emit_string(text[end:stop], None)
                end = stop + 1 + tok.count("#")
            elif kind == "close":
                end = self._php_open(end)
                self._add(";", "p", pos, self._fresh)
            elif tok == "#" and lang == "cs" and self._fresh:      # a preprocessor line
                end = text.find("\n", pos)
                pos = end if end >= 0 else n
                continue
            elif tok == "/" and lang in ("js", "rb") and self._regex_here(pos):
                end = self._regex(pos)
            else:
                self._add(tok, "n" if kind == "num" else "p", pos, self._fresh)
                if lang == "py":
                    depth = depth + 1 if tok in "([{" else max(depth - 1, 0) if tok in ")]}" else depth
            self._fresh = False
            pos = end

    def _php_open(self, pos: int) -> int:
        m = re.compile(r"<\?(?:php\b|=)", re.I).search(self.text, pos)
        return m.end() if m else len(self.text)

    def _regex_here(self, pos: int) -> bool:
        if not self.t:
            return True
        k, t = self.k[-1], self.t[-1]
        if k == "i":
            if t in _REGEX_AFTER:
                return True
            # Ruby: "get /x/" is an argument, "a / b" a division
            return self.lang == "rb" and self.text[pos - 1:pos] in " \t" and self.text[pos + 1:pos + 2] not in (" ", "=", "")
        return k == "p" and t not in (")", "]", "}", "<") and not (t == ">" and self.lang == "js")

    def _regex(self, pos: int) -> int:
        m = re.compile(r"/((?:[^/\\\[\n]|\\[^\n]|\[(?:[^\]\\\n]|\\[^\n])*+\])++)/[a-z]*").match(self.text, pos)
        if not m:
            self._add("/", "p", pos, self._fresh)
            return pos + 1
        self._add(m[1], "r", pos, self._fresh)
        return m.end()

    # ── structure ────────────────────────────────────────────────────────────

    def _match(self) -> None:
        t, k, m, up = self.t, self.k, self.m, self.up
        ruby = self.lang == "rb"
        stack: list = []
        open_count = {"(": 0, "[": 0, "{": 0, "do": 0}
        loop_line = -1
        for i in range(self.n):
            x = t[i]
            up[i] = stack[-1] if stack else -1
            if k[i] == "p":
                if x in _OPEN:
                    stack.append(i)
                    open_count[x[-1]] += 1
                elif x in _CLOSE:
                    self._pop(i, _CLOSE[x], stack, open_count)
            elif ruby and k[i] == "i" and t[i - 1] not in (".", "?.") and t[i + 1] != ":":
                if x == "end":
                    self._pop(i, "do", stack, open_count)
                elif x in _RB_OPEN:
                    if x in ("if", "unless", "while", "until") and not (self.first[i] or k[i - 1] == "p" and t[i - 1] not in (")", "]", "}")):
                        continue                           # a modifier: "x if y"
                    if x == "do" and loop_line == self.line(i):
                        continue                           # "while x do"
                    if x == "def" and self._endless(i):
                        continue
                    if x in ("while", "until", "for"):
                        loop_line = self.line(i)
                    stack.append(i)
                    open_count["do"] += 1

    def _endless(self, i: int) -> bool:
        """``def name(args) = expr``, without looking further than the same line."""
        j, depth, line = i + 2, 0, self._nl[bisect_right(self._nl, self.pos[i])] if self.pos[i] < (self._nl or [0])[-1] else len(self.text)
        while j < self.n and self.pos[j] < line:
            x = self.t[j]
            depth += (x == "(") - (x == ")")
            if depth == 0 and x == "=" and self.k[j] == "p":
                return True
            if depth == 0 and x not in (")", ".") and self.k[j] == "p" or j > i + 200:
                return False
            j += 1
        return False

    def _pop(self, i, want, stack, count) -> None:
        if not count[want]:
            return
        while stack:
            j = stack.pop()
            x = self.t[j][-1] if self.k[j] == "p" else "do"
            count[x] -= 1
            if x == want:
                self.m[i], self.m[j] = j, i
                self.up[i] = self.up[j]
                return

    # ── reading ──────────────────────────────────────────────────────────────

    def end(self, i: int) -> int:
        """Index of the bracket closing ``i``. When it is missing: the end of the file, or a near token once
        many were missing, so that broken code cannot make every reader walk the whole file."""
        if self.m[i] > i:
            return self.m[i]
        if i not in self._loose:
            self._loose[i] = self.n if len(self._loose) < 20 else min(self.n, i + 500)
        return self._loose[i]

    def split(self, a: int, b: int, sep: str = ",") -> list:
        """Ranges between top-level separators in tokens ``a`` to ``b`` (exclusive)."""
        out, start, i, t, m = [], a, a, self.t, self.m
        while i < b:
            if t[i] == sep and self.k[i] == "p":
                if i > start:
                    out.append((start, i))
                start = i + 1
            elif m[i] > i:
                i = m[i]
            i += 1
        if b > start:
            out.append((start, b))
        return out

    def args(self, i: int) -> list:
        """Argument ranges of the bracket at ``i``; none when it is never closed."""
        return self.split(i + 1, self.m[i]) if self.m[i] > i else []

    def skip_generic(self, i: int, limit: int = 200) -> int:
        """Index after a ``<...>`` group starting at ``i``, or ``i`` when there is none."""
        if self.t[i] != "<":
            return i
        depth, j = 0, i
        while j < self.n and j < i + limit:
            x = self.t[j]
            depth += (x == "<") - (x == ">")
            if depth == 0:
                return j + 1
            if x in (";", "{") and self.lang != "js":
                return i
            j = self.m[j] + 1 if x in "([{" and self.m[j] > j else j + 1
        return i

    def block_of(self, i: int, limit: int = 400) -> int:
        """Index of the ``{`` that encloses token ``i``, or -1."""
        j = self.up[i]
        while j >= 0 and self.t[j] != "{" and limit:
            j, limit = self.up[j], limit - 1
        return j if j >= 0 and self.t[j] == "{" else -1

    def dotted(self, i: int) -> tuple:
        """``(name, next index)`` of ``a.b::c`` starting at ``i``; an empty name when it is no identifier."""
        if self.k[i] != "i":
            return "", i
        parts, j = [self.t[i]], i + 1
        while self.t[j] in (".", "?.", "::", "->") and self.k[j] == "p" and self.k[j + 1] == "i":
            parts.append(self.t[j + 1])
            j += 2
        return ".".join(parts), j

    def before(self, i: int) -> tuple:
        """``(name, first index)`` of the dotted name that ends at token ``i``."""
        parts, j = [], i
        while self.k[j] == "i" and j >= 0:
            parts.append(self.t[j])
            if self.t[j - 1] in (".", "?.", "::", "->") and self.k[j - 2] == "i" and j >= 2:
                j -= 2
            else:
                return ".".join(reversed(parts)), j
        return "", i + 1

    def decorators(self, i: int) -> tuple:
        """``([(name, "(" or -1, token)], next index)`` of the ``@name(...)`` run that starts at ``i``."""
        out = []
        while self.t[i] == "@" and self.k[i + 1] == "i":
            if self.t[i + 1] == "interface":
                break
            name, j = self.dotted(i + 1)
            if self.t[j] == ":" and self.k[j + 1] == "i" and self.lang == "java":      # Kotlin: @field:NotNull
                name, j = self.dotted(j + 1)
            paren = j if self.t[j] == "(" and not (self.lang == "py" and self.first[j]) else -1
            out.append((name, paren, i))
            i = self.end(paren) + 1 if paren >= 0 else j
        return out, i

    def named_arg(self, paren: int, names: tuple, sep: str = "="):
        """Range of the value of the first argument ``name = value`` (or ``name: value``) with one of ``names``."""
        if paren < 0:
            return None
        for a, b in self.args(paren):
            if self.t[a] in names and self.t[a + 1] == sep and b > a + 2:
                return a + 2, b
        return None

    def plain_args(self, paren: int, sep: str = "=") -> list:
        """Argument ranges without a name."""
        return [(a, b) for a, b in self.args(paren) if self.t[a + 1] != sep or self.k[a] != "i"] if paren >= 0 else []
