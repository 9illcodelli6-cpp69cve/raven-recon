"""What a guard does, read from its body: who gets past it without a session?

The body is walked as a request that carries no login: a condition such as ``!req.user`` is true for it,
``req.user.role === "admin"`` is false, anything else may go either way. When every way ends in a 401/403, a
redirect to the login or a raised denial, the function is a guard; when such a request reaches ``next()`` it is
none, whatever its name says. A call that cannot be followed gives ``unknown``, never a guess.

Nothing is executed. This is a reading aid with the precision of tokens, not a proof.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, replace

from .model import Guard, body_guards, clip, kind_of, words_of

MAX_STEPS = 6000                    # tokens looked at per judgement
MAX_HOPS = 2

_WHO = frozenset("""user users uid userid session sessions token tokens auth authorization authenticated authenticate authentication principal identity jwt claims cookie cookies
    bearer credential credentials login logged loggedin signed account apikey operator subject viewer actor secret sid passport guard member subscriber""".split())
_ROLE = frozenset("""admin admins administrator role roles permission permissions perm perms privilege privileges can scope scopes superuser staff owner ownership policy ability
    capability capabilities cap acl moderator editor manage group groups""".split())
_TENANT = frozenset("tenant tenants org orgs organization organisation workspace team company".split())
_CSRF = frozenset("csrf xsrf nonce origin referer referrer forgery samesite".split())
_INPUT = frozenset("body query params param form args json input payload formdata postform formvalue dto".split())
_INPUT_NAMES = frozenset(("GET", "POST", "FILES", "$_GET", "$_POST", "$_REQUEST", "$_FILES", "data", "values"))
_CARRIER = frozenset("headers header cookies cookie session authorization bearer meta".split())
_EMPTY = frozenset(("null", "undefined", "None", "nil", "false", "False", "NULL", "Nil", "0", "nullptr"))
_ABSENT = frozenset("empty isempty isnull isnullorempty isnullorwhitespace isblank blank nil anonymous isanonymous isguest guest missing unauthenticated".split())
_MAYBE = frozenset("expired banned blocked invalid revoked disabled locked suspended limited throttled exceeded optional inactive deleted".split())
_DENY = frozenset("accesserror permissionerror unauthorized unauthorised unauthenticated forbidden permissiondenied accessdenied notauthenticated notauthorized notauthorised denied authenticationfailed".split())
_BAD_INPUT = frozenset("badrequest validationerror unprocessableentity validationexception unprocessable invalidargument".split())
_MESSAGE = re.compile(r"(?i)un-?auth|not (?:been )?(?:logged|signed|auth|allowed|permitted)|log ?in|sign ?in|forbidden|permission|denied|(?:no|missing|invalid|expired) (?:\w+ )?(?:token|session|credential|api key)")
_LOGIN = re.compile(r"(?i)log[-_]?in|sign[-_]?in|\bsso\b|(?:^|/)auth|oauth|saml|authenticate")
_NEXT = frozenset(("get_response", "next", "$next", "call_next", "_next", "doFilter", "proceed", "done", "nxt"))
_NEXT_CALL = frozenset(("ServeHTTP", "Next", "run", "handle", "doFilter", "InvokeAsync"))
_READERS = frozenset(("get", "header", "Get", "GetHeader", "getHeader", "cookie", "Cookie", "getCookie", "input", "query", "param", "post", "has", "filled", "string", "FormValue", "Query",
                      "getParameter", "GetString"))
_STOP = frozenset(("exit", "die", "wp_die", "wp_send_json", "wp_send_json_error", "wp_send_json_success", "abort", "panic", "auth_redirect", "halt"))
_ASKS = frozenset("verify require ensure check validate authorize authenticate assert decode loads unsign enforce protect parse introspect".split())
_REQUEST = frozenset("req request res resp response reply ctx context c w r rw writer event self this cls e err error args kwargs user".split())
_WORD = re.compile(r"^(?:if|else|elif|elsif|for|foreach|while|switch|case|catch|try|finally|return|throw|raise|await|new|typeof|function|func|and|or|not|in|is|do|end|unless|then)$")


@dataclass
class Body:
    """A function body: tokens ``a`` to ``b`` of ``src``. ``mode`` says how a request gets past it: by a ``next`` call,
    because the function returns (``falls``; ``hook`` when any answer given there ends the request), because it returns true (``bool``), unless it aborts (``gin``), or because it
    answers at all (``page``: the handler or script itself, which may end with ``exit``)."""

    src: object
    a: int
    b: int
    params: tuple = ()
    mode: str = "next"
    ref: object = None              # what the resolver needs to follow names from here
    name: str = ""

    @property
    def place(self) -> str:
        return f"{self.src.name}:{self.src.line(max(self.a - 1, 0))}"


@dataclass(frozen=True)
class Verdict:
    kind: str                       # auth | role | csrf | tenant | input | open | unknown
    why: str
    at: str = ""                    # where the body is
    flaw: str = ""                  # set when it refuses, but lets the request continue
    refuses: bool = False           # unknown, but something is refused
    by: str = "body"

    @property
    def protects(self) -> bool:
        return self.kind in ("auth", "role")


@dataclass
class _Out:
    """What can happen on the ways the request without a login can take."""

    got: dict = field(default_factory=dict)          # outcome -> reason
    pending: str = ""                                # a refusal was written, but the function goes on

    def add(self, what: str, why: str = "") -> None:
        self.got.setdefault(what, why)

    def merge(self, other: "_Out") -> None:
        for k, v in other.got.items():
            self.got.setdefault(k, v)
        self.pending = self.pending or other.pending


def _not(v):
    return None if v is None else not v


class Judge:
    """``resolve(body, token index of a called name, its first index) -> Body or None`` follows a call inside the project."""

    def __init__(self, resolve=None):
        self.resolve = resolve or (lambda body, i, first: None)
        self.include = lambda body, a, b: None       # PHP: the script behind a require statement
        self.known: dict = {}

    def helper(self, body: Body, i: int, first: int, depth: int = 0):
        """Verdict about the function called at token ``i`` of ``body``, None when it is not in the project."""
        target = self.resolve(body, i, first)
        if target is None:
            return None
        t, end = body.src.t, body.src.end(i + 1) if body.src.t[i + 1] == "(" else i
        onward = any(t[x] in ("next", "$next") for x in range(i + 2, end)) or t[end + 1] == "("
        return self.judge(replace(target, mode="next" if onward else target.mode if target.mode != "next" else "falls"), depth)

    def handler(self, body: Body) -> list:
        """Guards a handler applies itself, in its own code or through a helper of the project."""
        found = body_guards(body.src, body.a, body.b, lambda i: self.helper(body, i, body.src.before(i)[1], 1))
        if found and not any(g.kind == "role" for g in found):
            verdict = self.judge(replace(body, mode="page"))
            if verdict.kind == "role":
                found.append(Guard("check in the handler", "handler", "role", "body", verdict.why, verdict.at))
        return found

    def judge(self, body: Body, depth: int = 0) -> Verdict:
        key = (body.src.name, body.a, body.mode)
        if key not in self.known:
            self.known[key] = Verdict("unknown", "it calls itself", body.place)
            try:
                self.known[key] = _Walk(self, body, depth).verdict()
            except RecursionError:
                self.known[key] = Verdict("unknown", "the body is nested too deeply to follow", body.place, refuses=True)
        return self.known[key]


class _Walk:
    def __init__(self, judge: Judge, body: Body, depth: int):
        self.judge, self.body, self.depth = judge, body, depth
        self.s = body.src
        self.t, self.k, self.m = self.s.t, self.s.k, self.s.m
        self.lang = self.s.lang
        self.vars: dict = {}                         # name -> facets of what it was set from
        self.calls = {p for p in body.params if p and p.lstrip("$") not in _REQUEST}
        self.configured(body.params)
        self.steps = 0
        self.nested = False                          # the logic is in an inner function (decorator, factory)
        self.other = _Out()                          # ways only a request with a login can take
        self.facets_seen: set = set()
        self.cond: list = []                         # facets of the conditions around the current statement

    def configured(self, names) -> None:
        """``requireRole(roles)``: the parameter says what is asked for, not who is asking."""
        for n in names:
            if words_of(n) & _ROLE and not words_of(n) & {"user", "session", "token"}:
                self.vars[n] = {"config"}

    # ── result ───────────────────────────────────────────────────────────────

    def verdict(self) -> Verdict:
        b, out = self.body, _Out()
        falls = self.block(b.a, min(b.b, b.a + MAX_STEPS), out)
        if b.b - b.a > MAX_STEPS:
            return Verdict("unknown", "the body is too long to follow", b.place, refuses=True)
        if falls and b.mode in ("falls", "hook", "gin", "page") and not self.nested:
            self.passed(out, "the end is reached")
        got = out.got
        at = b.place
        refused = [k for k in ("role", "auth", "tenant") if k in got]
        every = {**self.other.got, **got}
        if "pass" not in got:
            if refused or "stop" in got and "who" in self.facets_seen and not {"?", "input"} & set(got):
                kind = "role" if "role" in every or "named role" in every else "auth"
                return Verdict(kind, got.get(kind) or every.get(kind) or got.get(refused[0] if refused else "stop") or "stops a request without a login", at)
            for kind in ("role", "auth"):
                if "named " + kind in got:
                    return Verdict(kind, got["named " + kind], at, by="name")
            if "csrf" in got:
                return Verdict("csrf", got["csrf"], at)
            return Verdict("unknown", got.get("?") or got.get("opaque") or "no way through it was recognised", at, refuses="?" in got)
        if "leak" in got:
            return Verdict("open", got["leak"], at, flaw="goes on after refusing")
        if {"role", "auth"} & set(got):
            kind = "role" if "role" in every else "auth"
            return Verdict(kind, f"{got.get(kind) or got.get('auth') or got.get('role')}; lets some requests through: {got['pass']}"[:300], at)
        for kind in ("role", "auth"):
            if "named " + kind in got:
                return Verdict(kind, got["named " + kind], at, by="name")
        if "opaque" in got:
            return Verdict("unknown", got["opaque"], at, refuses="?" in got)
        for kind in ("tenant", "csrf"):
            if kind in got:
                return Verdict(kind, got[kind], at)
        if "?" in got:
            return Verdict("unknown", got["?"], at, refuses=True)
        if "input" in got:
            return Verdict("input", got["input"], at)
        if {"role", "auth"} & set(self.other.got):
            return Verdict("open", "it refuses only a request that presents a login of its own; one without any passes", at, flaw="passes a request without a login")
        return Verdict("open", "it lets every request through", at)

    def passed(self, out: _Out, why: str) -> None:
        if out.pending:
            out.add("leak", out.pending)
        out.add("pass", why)

    # ── statements ───────────────────────────────────────────────────────────

    def block(self, a: int, b: int, out: _Out) -> bool:
        """Walk statements; False when the request cannot reach the end of them."""
        i = a
        while i < b and self.steps < 4 * MAX_STEPS:
            self.steps += 1
            j, falls = self.statement(i, b, out)
            if not falls:
                return False
            i = max(j, i + 1)
        return True

    def body_range(self, j: int, b: int, head: int) -> tuple:
        """``(start, end, next)`` of the block or single statement that begins at ``j``; ``head`` is its keyword."""
        s, t = self.s, self.t
        if self.lang == "py":                        # j is the ":"
            if not s.first[j + 1]:
                end = self.line_end(j + 1, b)
                return j + 1, end, end
            col, end = s.col(head), j + 1
            while end < b and not (s.first[end] and s.col(end) <= col):
                end = self.m[end] + 1 if self.m[end] > end else end + 1
            return j + 1, min(end, b), min(end, b)
        if t[j] == "{":
            end = min(s.end(j), b)
            return j + 1, end, end + 1
        end = self.line_end(j, b)
        return j, end, end

    def line_end(self, i: int, b: int) -> int:
        """Index after the statement at ``i``."""
        s, t, m, k = self.s, self.t, self.m, self.k
        j = i
        while j < b:
            if t[j] == ";" and k[j] == "p":
                return j + 1
            if j > i and s.first[j] and self.lang not in ("php",):
                if self.lang in ("py", "rb"):
                    if t[j - 1] not in ("\\", ",", ".", "&&", "||", "and", "or") and t[j] not in (".", "&&", "||"):
                        return j
                elif self.lang != "java" or s.name.endswith((".kt", ".kts")):
                    if not (k[j - 1] == "p" and t[j - 1] not in (")", "]", "}")) and t[j] not in (".", "?.", "&&", "||", "?", ":", "+", ",", ")", "=>", "||="):
                        return j
            if t[j] in (")", "}", "]") and k[j] == "p" and j > i and m[j] < i:
                return j
            j = m[j] + 1 if m[j] > j else j + 1
        return b

    def condition(self, i: int, b: int) -> tuple:
        """``(a, b, index of the block)`` of the condition after the keyword at ``i``."""
        s, t, m = self.s, self.t, self.m
        if self.lang == "py":
            j = i + 1
            while j < b and t[j] != ":":
                j = m[j] + 1 if m[j] > j else j + 1
            return i + 1, j, j
        if self.lang in ("go", "rs"):
            a = j = i + 1
            while j < b and t[j] != "{":
                if t[j] == ";":                      # if x, err := f(); err != nil {
                    self.assign(a, j)
                    a = j + 1
                j = m[j] + 1 if m[j] > j else j + 1
            return a, j, j
        if self.lang == "rb":
            j = i + 1
            while j < b and not s.first[j] and t[j] not in ("then", ";"):
                j = m[j] + 1 if m[j] > j else j + 1
            return i + 1, j, j + (t[j] in ("then", ";"))
        j = i + 1 if t[i + 1] == "(" else i + 1 + (t[i + 1] == "constexpr")
        end = s.end(j)
        return j + 1, end, end + 1

    def statement(self, i: int, b: int, out: _Out) -> tuple:
        t, k = self.t, self.k
        x = t[i] if k[i] == "i" else ""
        if k[i] == "p" and t[i] in (";", "}", ")", ","):
            return i + 1, True
        if t[i] == "{" and k[i] == "p":
            end = min(self.s.end(i), b)
            return end + 1, self.block(i + 1, end, out)
        if x == "}":
            return i + 1, True
        if x in ("if", "elif", "elsif", "unless"):
            return self.branch(i, b, out)
        if x == "try" or x == "begin" and self.lang == "rb":
            return self.attempt(i, b, out)
        if x in ("for", "foreach", "while", "switch", "match", "case", "until") and self.lang != "rb" or x in ("while", "until", "for", "case") and self.lang == "rb":
            return self.maybe(i, b, out)
        if x == "with" and self.lang == "py" or x == "async" and t[i + 1] == "with":
            a, e, n = self.body_range(self.condition(i, b)[2], b, i)
            return n, self.block(a, e, out)
        if x == "do" and t[i + 1] == "{":
            end = min(self.s.end(i + 1), b)
            return end + 1, self.block(i + 2, end, out)
        if self.lang == "py" and (t[i] == "@" or x in ("def", "class") or x == "async" and t[i + 1] == "def"):
            return self.inner_def(i, b, out)
        if self.body.mode == "page" and self.lang == "php" and (x == "function" and k[i + 1] == "i" or x in ("class", "trait", "interface", "final", "abstract")):
            while i < b and t[i] not in ("{", ";"):  # a declaration in a script runs nothing
                i = self.m[i] + 1 if self.m[i] > i else i + 1
            return (self.s.end(i) + 1 if t[i] == "{" else i + 1), True
        if x == "function" and k[i + 1] == "i" and t[i + 2] == "(" or x == "async" and t[i + 1] == "function" and k[i + 2] == "i":
            paren = i + 2 + (x == "async")
            return self.inner(paren, i, b, out)
        if x == "else":                              # left over from broken code
            return i + 1, True
        end = self.line_end(i, b)
        return max(end, i + 1), self.simple(i, max(end, i + 1), out)

    def inner(self, paren: int, i: int, b: int, out: _Out) -> tuple:
        end = self.s.end(paren) + 1
        while end < b and self.t[end] != "{":
            end += 1
        if end >= b:
            return b, True
        self.function(paren, end + 1, self.s.end(end), out)
        return self.s.end(end) + 1, True

    def inner_def(self, i: int, b: int, out: _Out) -> tuple:
        t = self.t
        j = self.s.decorators(i)[1]
        j += t[j] == "async"
        if t[j] not in ("def", "class"):
            return i + 1, True
        a, e, n = self.body_range(self.condition(j + 1, b)[2], b, j)
        if t[j] == "class":
            return n, True
        self.function(j + 2, a, e, out)
        return n, True

    def function(self, paren: int, a: int, b: int, out: _Out) -> None:
        """An inner function: the one that handles the request in a factory, a decorator or a callback."""
        names = {self.t[x] for x, _ in self.s.args(paren)} if self.t[paren] == "(" else set()
        names |= {self.t[y - 1] for _, y in self.s.args(paren)} if self.t[paren] == "(" and self.lang == "php" else set()
        before, self.calls = self.calls, self.calls | {n for n in names if n and n.lstrip("$") not in _REQUEST}
        self.nested = True
        self.configured(names)
        mine = _Out()
        falls = self.block(a, b, mine)
        if falls and self.body.mode in ("falls", "hook", "gin", "page"):
            self.passed(mine, "the end is reached")
        out.merge(mine)
        self.calls = before

    def branch(self, i: int, b: int, out: _Out) -> tuple:
        t = self.t
        a, e, j = self.condition(i, b)
        value, facets = self.truth(a, e)
        if t[i] == "unless":
            value = _not(value)
        text = self.s.raw(a, e, 80)
        alt = None
        if self.lang == "rb":
            end = self.m[i] if self.m[i] > i else b
            stop = next((x for x in self.same_level(j, end) if t[x] in ("else", "elsif")), end)
            then, alt, nxt = (j, stop), ((stop + (t[stop] == "else"), end) if stop < end else None), min(end + 1, b)
        else:
            if self.lang == "php" and t[j] == ":":   # if (..): ... endif;
                stop = next((x for x in self.same_level(j + 1, b) if t[x] in ("endif", "else", "elseif")), b)
                last = next((x for x in self.same_level(stop, b) if t[x] == "endif"), b)
                then, nxt = (j + 1, stop), min(last + 1, b)
                alt = (stop + 1 + (t[stop + 1] == ":"), last) if t[stop] == "else" else None
            else:
                x, y, nxt = self.body_range(j, b, i)
                then = (x, y)
                if t[nxt] in ("else", "elif", "elseif", "except") and nxt < b and t[nxt] != "except":
                    if t[nxt] == "elif":
                        alt = (nxt, self.chain_end(nxt, b))
                        nxt = alt[1]
                    elif t[nxt] == "elseif" or t[nxt + 1] == "if":
                        start = nxt + (t[nxt] == "else")
                        alt = (start, self.chain_end(start, b))
                        nxt = alt[1]
                    else:
                        x, y, nxt = self.body_range(nxt + 1, b, nxt)
                        alt = (x, y)
        return nxt, self.choose(value, facets, text, then, alt, out)

    def same_level(self, a: int, b: int):
        while a < b:
            if self.k[a] == "i":
                yield a
            a = self.m[a] + 1 if self.m[a] > a else a + 1

    def chain_end(self, i: int, b: int) -> int:
        """Index after an ``if .. else if .. else`` chain that begins at ``i``."""
        for _ in range(200):
            _, _, j = self.condition(i, b)
            n = self.body_range(j, b, i)[2]
            if n < b and self.t[n] in ("elif", "elseif"):
                i = n
            elif n < b and self.t[n] == "else":
                if self.t[n + 1] != "if":
                    return self.body_range(n + 1, b, n)[2]
                i = n + 1
            else:
                return n
        return b

    def choose(self, value, facets: set, text: str, then, alt, out: _Out) -> bool:
        """Both sides of a condition; ``value`` is its truth for a request without a login, None when it depends."""
        self.facets_seen |= facets
        yes, no = _Out(pending=out.pending), _Out(pending=out.pending)
        self.cond.append(facets)
        go_yes = self.block(*then, yes)
        self.cond[-1] = facets
        go_no = self.block(*alt, no) if alt else True
        self.cond.pop()
        if value is None and "maybe" in facets and "who" in facets and any(not yes.got.get(w, "401").startswith("401") for w in ("auth", "role")):
            yes.got = {("?" if w in ("auth", "role") else w): v for w, v in yes.got.items()}    # a banned or expired user, not a missing login
        if value is None and "pass" not in yes.got and {"auth", "role"} & set(yes.got) and not ("csrf" in facets and "who" not in facets):
            value = True                             # "if <something I cannot read> answer 401": that is what the code says
        elif value is None and alt and "pass" in yes.got and "pass" not in no.got and {"auth", "role"} & set(no.got) and facets & {"who", "role"}:
            value = False
        if value is True:
            out.merge(yes)
            self.other.merge(no)
            out.pending = yes.pending if go_yes else out.pending
            return go_yes
        if value is False:
            self.other.merge(yes)
            out.merge(no)
            out.pending = no.pending if go_no else out.pending
            return go_no
        for side in (yes, no):
            if "pass" in side.got and not side.got["pass"].startswith("if "):
                side.got["pass"] = f"if {text}" if side is yes else side.got["pass"]
        pending = (yes.pending if go_yes else "") or (no.pending if go_no else "")
        out.merge(yes)
        out.merge(no)
        out.pending = pending
        return go_yes or go_no

    def attempt(self, i: int, b: int, out: _Out) -> tuple:
        """``try``: when no handler refuses or rethrows, an exception inside does not stop the request."""
        s, t = self.s, self.t
        rows = []
        if self.lang == "rb":
            end = self.m[i] if self.m[i] > i else b
            marks = [x for x in self.same_level(i + 1, end) if t[x] in ("rescue", "ensure", "else") and s.first[x]] + [end]
            a, e, n = i + 1, marks[0], end + 1
            rows = [(next((y for y in range(x + 1, z) if s.first[y]), z), z) for x, z in zip(marks, marks[1:]) if t[x] == "rescue"]
        else:
            j = i + 1
            if t[j] == "(" and self.lang == "java":
                j = s.end(j) + 1
            a, e, n = self.body_range(j, b, i)
            while n < b and t[n] in ("catch", "except", "finally", "else"):
                word, head = t[n], n
                if self.lang == "py":
                    j = self.condition(n, b)[2]
                else:
                    j = s.end(n + 1) + 1 if t[n + 1] == "(" else n + 1
                if t[j] not in ("{", ":"):
                    break
                x, y, n = self.body_range(j, b, head)
                if word in ("catch", "except"):
                    rows.append((x, y))
        main, caught = _Out(pending=out.pending), _Out(pending=out.pending)
        falls = self.block(a, e, main)
        seen = self.facets(a, e)
        self.facets_seen |= seen
        self.cond.append(seen)
        after = [self.block(x, y, caught) for x, y in rows]
        self.cond.pop()
        unsure = [w for w in ("opaque", "named auth", "named role") if w in main.got]
        if rows and (unsure or seen & {"who", "role"}):
            if {"auth", "role"} & set(caught.got) and "pass" not in caught.got:
                # the check inside fails without a login and the handler refuses
                out.merge(caught)
                self.other.merge(main)
                return n, any(after)
            if "?" not in caught.got:                # the exception is swallowed: nobody is stopped
                main.got = {w: v for w, v in main.got.items() if w not in unsure}
        out.merge(main)
        out.merge(caught)
        return n, falls or any(after)

    def maybe(self, i: int, b: int, out: _Out) -> tuple:
        """Loops and switches: their content may or may not run."""
        t = self.t
        if self.lang == "rb":
            end = self.m[i] if self.m[i] > i else b
            a, e, n = i + 1, end, end + 1
        else:
            a, e, n = self.body_range(self.condition(i, b)[2], b, i)
        inner = _Out(pending=out.pending)
        facets = self.facets(i + 1, e)
        self.facets_seen |= facets
        if t[i] in ("switch", "match", "case"):
            kinds = [w for w, _ in self.answers(a, e, facets)]
            for w in kinds:
                inner.add("?", f"a {t[i]} at line {self.s.line(i)} refuses some requests")
            if any(self.is_pass(x) for x in range(a, e)):
                inner.add("pass", f"in a {t[i]}")
            inner.add("opaque", f"a {t[i]} at line {self.s.line(i)} was not followed")
        else:
            self.cond.append(facets)
            self.block(a, e, inner)
            self.cond.pop()
            if {"auth", "role"} & set(inner.got):
                inner.got = {("?" if k in ("auth", "role") else k): v for k, v in inner.got.items()}
        out.merge(inner)
        return n, True

    # ── one statement ────────────────────────────────────────────────────────

    def functions(self, a: int, b: int) -> list:
        """``(paren, start, end, whole range)`` of the functions written inside an expression."""
        s, t, m, k = self.s, self.t, self.m, self.k
        out, i = [], a
        while i < b:
            x = t[i]
            if x in ("function", "func", "fn", "fun") and k[i] == "i":
                paren = i + 1 if t[i + 1] == "(" else i + 2
                if t[paren] == "(" and m[paren] > paren:
                    j = m[paren] + 1
                    while j < b and t[j] not in ("{", ";", "=>"):
                        j = m[j] + 1 if m[j] > j else j + 1
                    if t[j] == "{" and m[j] > j:
                        out.append((paren, j + 1, m[j], i, m[j] + 1, False))
                        i = m[j] + 1
                        continue
                    if t[j] == "=>":                 # PHP fn () => expression
                        out.append((paren, j + 1, b, i, b, True))
                        break
            elif x in ("=>", "->") and k[i] == "p" and not (self.lang == "php") and t[i + 1] and (x == "=>" or t[i + 1] == "{" or t[i - 1] == ")"):
                if self.lang in ("js", "cs", "java"):
                    paren = m[i - 1] if t[i - 1] == ")" else i - 2
                    start = paren if t[i - 1] == ")" else i - 1
                    if t[i + 1] == "{" and m[i + 1] > i:
                        out.append((paren, i + 2, m[i + 1], start, m[i + 1] + 1, False))
                        i = m[i + 1] + 1
                        continue
                    up = s.up[i]
                    end = m[up] if 0 <= up and a <= up and m[up] > i else b
                    comma = next((y for _, y in s.split(i + 1, end)[:1]), end)
                    out.append((paren, i + 1, comma, start, comma, True))
                    i = comma
                    continue
            elif self.lang == "rb" and (x == "do" and k[i] == "i" or x == "{" and k[i - 1] == "p" and t[i - 1] == ")") and m[i] > i:
                out.append((-1, i + 1, m[i], i, m[i] + 1, False))
                i = m[i] + 1
                continue
            i += 1
        return out

    def simple(self, a: int, b: int, out: _Out) -> bool:
        s, t, k, m = self.s, self.t, self.k, self.m
        x = t[a]
        if self.lang == "rb":                        # return head(401) unless current_user
            cut = next((y for y in self.same_level(a + 1, b) if t[y] in ("if", "unless") and not s.first[y]), -1)
            if cut > 0:
                value, facets = self.truth(cut + 1, b)
                return self.choose(_not(value) if t[cut] == "unless" else value, facets, s.raw(cut + 1, b, 80), (a, cut), None, out)
            tail = next((y for y in range(a + 1, b) if t[y] in ("or", "||") and s.up[y] == s.up[a]), -1)
            if tail > 0 and self.answers(tail + 1, b, set()):        # current_user or redirect_to login_path
                value, facets = self.truth(a, tail)
                return self.choose(_not(value), facets, s.raw(a, tail, 80), (tail + 1, b), None, out)
        if x in ("require", "require_once", "include", "include_once") and self.lang == "php":
            target = self.judge.include(self.body, a, b) if self.depth < 4 else None
            v = self.judge.judge(target, self.depth + 1) if target else None
            if v is not None and v.protects:
                out.add(v.kind, f"{v.at.rpartition(':')[0]}: {v.why}")
                return False
            if v is not None and v.flaw == "goes on after refusing":
                out.pending = out.pending or v.why
            elif v is not None and v.refuses or target is None and kind_of(s.raw(a + 1, b, 120).rpartition("/")[2].split(".")[0]) in ("auth", "role"):
                out.add("opaque", f"{s.raw(a, b, 80)} was not followed")
            return True
        if x in ("abort_if", "abort_unless", "throw_if", "throw_unless") and t[a + 1] == "(" and len(s.args(a + 1)) > 1:
            rows = s.args(a + 1)
            value, facets = self.truth(*rows[0])
            self.facets_seen |= facets
            kinds = [w for w, _ in self.answers(rows[1][0], m[a + 1], facets)] or ["?"]
            value = _not(value) if x.endswith("unless") else value
            if kinds[0] in ("auth", "role") and value is not False:
                out.add(kinds[0], s.raw(a, b, 100))
                return False
            (self.other if value is False else out).add(kinds[0], s.raw(a, b, 100))
            return value is not True
        self.assign(a, b)
        returns = x in ("return", "throw", "raise") and k[a] == "i"
        start = a + returns
        nested = self.functions(start, b)
        # cond ? x : y
        if not nested or nested[0][3] > start:
            mark = next((y for y in range(start, b) if t[y] == "?" and k[y] == "p" and s.up[y] == s.up[a]), -1)
            colon = next((y for y in range(mark + 1, b) if t[y] == ":" and s.up[y] == s.up[a]), -1) if mark > 0 else -1
            if colon > 0 and self.lang in ("js", "php", "java", "cs") and (any(self.is_pass(y) for y in range(mark, b)) or self.answers(mark, b, set())):
                first = start
                value, facets = self.truth(first, mark)
                go = self.choose(value, facets, s.raw(first, mark, 80), (mark + 1, colon), (colon + 1, b), out)
                return go and not returns
        if returns and x == "return" and self.body.mode == "bool":
            return self.returned(start, b, nested, out)
        skip = [(p[3], p[4]) for p in nested]
        facets = set().union(*self.cond) if self.cond else set()
        mine = self.facets(a, b, skip)
        for paren, x1, y1, _, _, expression in nested:
            self.cond.append(mine)
            if expression:
                before, self.nested = self.calls, True
                self.calls = self.calls | {t[p] for p, _ in s.args(paren) if t[p].lstrip("$") not in _REQUEST} if paren >= 0 and t[paren] == "(" else self.calls
                inner = _Out(pending=out.pending)
                if self.body.mode == "bool":
                    self.returned(x1, y1, self.functions(x1, y1), inner)
                else:
                    self.simple(x1, y1, inner)
                out.merge(inner)
                self.calls = before
            else:
                was = self.nested
                self.function(paren, x1, y1, out)
                self.nested = was or returns or t[a] in ("const", "let", "var") or self.body.mode == "next"
            self.cond.pop()
        got = self.answers(start, b, facets | mine, skip)
        for what, why in got:
            out.add(what, why)
        stops = any(t[y] in _STOP and k[y] == "i" and (t[y + 1] == "(" or self.lang == "php") for y in range(a, b) if not _in(y, skip))
        aborts = any(k[y] == "i" and t[y].startswith("Abort") for y in range(a, b))
        rails = self.lang == "rb" and x in ("head", "render", "redirect_to", "raise", "authenticate_or_request_with_http_basic", "authenticate_or_request_with_http_token", "request_http_basic_authentication")
        refused = next((why for what, why in got if what in ("auth", "role")), "")
        raised = x in ("throw", "raise", "abort") or any(t[y] == "throw" and t[y + 1] == "(" for y in range(a, b))
        for y in range(start, b):
            if not _in(y, skip) and self.is_pass(y):
                if k[y] == "i" and t[y] == "next" and self.lang == "js" and m[y + 1] > y + 2:       # next(error)
                    if not refused:
                        out.add("?", s.raw(a, b, 100))
                    return False
                self.passed(out, "")
                if refused:
                    continue
                return False if returns else True
        if self.body.mode == "gin" and not aborts:
            if refused:
                out.pending = out.pending or f"it answers {refused} but does not abort, so the handler runs too"
            if returns:
                self.passed(out, "a return without Abort")
                return False
            self.follow(a, b, skip, out)
            return True
        if aborts:
            if not got:
                out.add("auth" if out.pending or "who" in facets | mine else "?", s.raw(a, b, 100))
                out.pending = ""
            return False
        if self.body.mode == "page" and (returns or stops) and not raised and not refused and "csrf" not in dict(got):
            if x == "return" and self.follow(a, b, skip, out) is False:
                return False
            self.passed(out, "it answers")
            return False
        if returns or stops or raised or rails:
            if not got:
                if returns and x == "return":
                    followed = self.follow(a, b, skip, out)
                    if followed is False:
                        return False
                    if self.body.mode in ("falls", "hook") and not any(p[3] == start for p in nested) and not self.returns_inner(start, b):
                        self.passed(out, "a plain return")
                    elif b - start > 1 and not nested and not self.returns_inner(start, b):
                        out.add("stop", f"returns without calling the handler: {s.raw(a, b, 80)}")
                elif x in ("raise", "throw") or raised:
                    out.add("?", s.raw(a, b, 100))
                elif stops or rails:
                    out.add("stop", s.raw(a, b, 80))
            return False
        if refused and (self.body.mode == "hook" or self.lang == "js" and self.body.mode == "falls"):
            return False
        if refused:
            out.pending = out.pending or f"it answers {refused} but does not stop there"
        return self.follow(a, b, skip, out) is not False

    def returns_inner(self, a: int, b: int) -> bool:
        """``return wrapper`` in a decorator or factory."""
        return self.nested and b - a <= 2 and self.k[a] == "i" and self.t[a] not in ("None", "nil", "null")

    def returned(self, a: int, b: int, nested: list, out: _Out) -> bool:
        """``return expression`` of a function that answers yes or no."""
        while self.t[b - 1] == ";":
            b -= 1
        if nested and nested[0][3] == a:
            return False
        for what, why in self.answers(a, b, set()):
            out.add(what, why)
            return False
        value, facets = self.truth(a, b)
        self.facets_seen |= facets
        text = self.s.raw(a, b, 80)
        kind = "role" if "role" in facets else "auth" if "who" in facets else ""
        if value is False:
            out.add(kind or ("auth" if any(f & {"who", "role"} for f in self.cond) else "stop"), f"returns {text}")
        elif value is True:
            self.passed(out, "")
        else:
            got = self.named(a, b, [])
            if got:
                out.add("named " + got[0], got[1])
            elif "csrf" in facets:
                out.add("csrf", f"returns {text}")
                out.add("pass", "")
            else:
                out.add("opaque", f"returns {text}")
        return False

    def assign(self, a: int, b: int) -> None:
        """Remember what a variable was made from."""
        s, t, k = self.s, self.t, self.k
        for i in range(a, min(b, a + 40)):
            if t[i] in ("=", ":=") and k[i] == "p" and i > a:
                facets = {"config"} if any(t[x] in ("reflector", "Reflect", "getAllAndOverride", "SetMetadata") for x in range(i + 1, min(b, i + 30))) else self.facets(i + 1, b)
                for j in range(a, i):
                    if k[j] == "i" and t[j] not in ("const", "let", "var", "final", "err", "_", "ok", "mut") and t[j - 1] not in (".", "->"):
                        self.vars[t[j]] = facets
                    elif t[j] == "ok":
                        self.vars["ok"] = facets
                return

    def is_pass(self, i: int) -> bool:
        t, k = self.t, self.k
        if k[i] != "i":
            return False
        if t[i] == "yield":
            return True
        if t[i + 1] != "(":
            return False
        if t[i - 1] in (".", "->", "::", "?."):
            owner = t[i - 2]
            return t[i] in _NEXT_CALL and (owner in self.calls or owner in _NEXT or t[i] == "Next") or t[i] in ("doFilter", "proceed", "dispatch", "get_response")
        return t[i] in _NEXT or t[i] in self.calls

    def answers(self, a: int, b: int, facets: set, skip=()) -> list:
        """Refusals written in tokens ``a`` to ``b``: ``(auth | role | csrf | tenant | input | stop | ?, text)``."""
        s, t, k, m = self.s, self.t, self.k, self.m
        out = []
        around = facets.union(*self.cond) if self.cond else set(facets)

        def refuse(code: str, text: str) -> None:
            if "csrf" in around and not around & {"role"} and not ("who" in around and code == "401"):
                out.append(("csrf", text))
            elif code == "401":
                out.append(("role" if "role" in around else "auth", text))
            elif "role" in around:
                out.append(("role", text))
            elif "tenant" in around and "who" not in around:
                out.append(("tenant", text))
            elif "who" in around or "who" in self.facets_seen:
                out.append(("auth", text))
            elif facets & {"limit"}:
                out.append(("input", text))
            else:
                out.append(("?", f"answers 403 at line {s.line(a)}, for a reason that was not recognised"))

        raises = t[a] in ("throw", "raise") or t[a - 1] in ("throw", "raise") and k[a - 1] == "i"
        for i in range(a, b):
            if _in(i, skip):
                continue
            x, kind = t[i], k[i]
            if kind == "n" and x in ("401", "403") or kind == "s" and re.match(r"(?:HTTP/[\d.]+ )?(401|403)\b", x[:20]):
                refuse("401" if "401" in x[:20] else "403", "401" if "401" in x[:20] else "403")
            elif kind in "iy":
                low = x.replace("_", "").lower()
                core = next((d for d in _DENY if d in low), "") if len(x) < 80 else ""
                if core and not low.startswith(("is", "handle", "on")) and not (kind == "i" and t[i - 1] in ("function", "def", "class", "func")):
                    refuse("403" if core in ("forbidden", "permissiondenied", "accessdenied", "denied", "notauthorized", "notauthorised") else "401", x)
                elif any(d in low for d in _BAD_INPUT):
                    out.append(("input", x))
                elif kind == "i" and ("redirect" in low or x == "header" or x == "Location") and (t[i + 1] == "(" or self.lang == "rb" and low.startswith("redirect")):
                    stop = m[i + 1] if t[i + 1] == "(" and m[i + 1] > i else b
                    text = " ".join([t[y] for y in range(i, stop) if k[y] in "siy"] + [p for y in range(i, stop) for _, p in s.parts.get(y, ())])[:300]
                    if x == "header" and not re.search(r"(?i)location\s*:", text):
                        continue
                    if x == "auth_redirect" or _LOGIN.search(text):
                        out.append(("auth", "a redirect to the login"))
                    else:
                        out.append(("stop", "a redirect"))
                elif x == "auth_redirect":
                    out.append(("auth", "auth_redirect()"))
                elif kind == "i" and x in ("wp_send_json_error", "wp_die", "abort", "die", "exit") and not out and around & {"role", "who", "csrf", "tenant"}:
                    codes = [t[y] for y in range(i, b) if k[y] == "n"]
                    if not set(codes) & {"401", "403", "400", "404", "422"}:
                        refuse("401" if "role" not in around and "who" in around and "csrf" not in around else "403", x + "()")
            elif kind == "n" and x in ("400", "404", "405", "406", "409", "410", "413", "415", "422", "429", "500", "502", "503") and t[i - 1] in ("(", ",", ":", "=") :
                out.append(("input", x))
        if not out and (raises or self.lang == "js" and any(t[y] == "next" and m[y + 1] > y + 2 for y in range(a, b))):
            words = [t[y] for y in range(a, b) if k[y] == "s" and not _in(y, skip)]
            text = next((w for w in words if _MESSAGE.search(w[:200])), "")
            if text:
                refuse("401", f'"{text[:60]}"')
        rank = ("role", "auth", "tenant", "csrf", "input", "?", "stop")
        return sorted(dict(reversed(out)).items(), key=lambda r: rank.index(r[0])) if out else []

    def named(self, a: int, b: int, skip) -> tuple:
        """A call into code that is not in the tree, whose name says it is a guard."""
        for i in range(a, b):
            if self.k[i] == "i" and self.t[i + 1] == "(" and not _in(i, skip) and not _WORD.match(self.t[i]):
                name, first = self.s.before(i)
                kind = kind_of(name)
                if kind in ("auth", "role") and not self.judge.resolve(self.body, i, first) and words_of(name) & (_ASKS | {"guard", "login"}):
                    return kind, f"hands over to {name}(), which is not in the tree"
        return ()

    def follow(self, a: int, b: int, skip, out: _Out):
        """Calls in a statement. False: a helper of the project refuses the request without a login."""
        t, k = self.t, self.k
        for i in range(a, b):
            bare = self.lang == "rb" and i == a and t[i + 1] not in ("=", ".", "[")
            if k[i] != "i" or t[i + 1] != "(" and not bare or _in(i, skip) or _WORD.match(t[i]) or self.is_pass(i):
                continue
            name, first = self.s.before(i)
            words = words_of(name)
            given = {t[x] for x in range(i + 2, self.s.end(i + 1)) if k[x] == "i"} if t[i + 1] == "(" else set()
            v = self.judge.helper(self.body, i, first, self.depth + 1) if self.depth < MAX_HOPS else None
            if v is not None:
                if v.protects:
                    out.add(v.kind, f"{name}(): {v.why}")
                    return False
                if v.kind == "unknown" and (v.refuses or words & _ASKS) or "next" in given and v.kind != "open":
                    out.add("opaque", f"{name}(): {v.why}")
                elif v.kind in ("csrf", "tenant", "input"):
                    out.add(v.kind, f"{name}(): {v.why}")
                continue
            kind = kind_of(name)
            if words & _CSRF and words & _ASKS | {"check"} & words:
                last = self.s.args(i + 1)[-1] if t[i + 1] == "(" and len(self.s.args(i + 1)) > 2 else (0, 0)
                if t[last[0]] != "false":            # check_ajax_referer("x", "n", false) only returns an answer, which nobody reads here
                    out.add("csrf", f"{name}()")
            elif kind in ("auth", "role") and words & _ASKS:
                out.add("named " + kind, f"hands over to {name}(), which is not in the tree")
                if "next" in given:
                    return False
            elif {"next", "$next"} & given or words & _ASKS and self.facets(i, self.s.end(i + 1)) & {"who", "role"}:
                out.add("opaque", f"{name}() was not found in the tree")
        return None

    # ── conditions ───────────────────────────────────────────────────────────

    def facets(self, a: int, b: int, skip=()) -> set:
        """What tokens talk about: ``who`` (a login), ``role``, ``tenant``, ``csrf``, ``input``, ``limit``."""
        s, t, k = self.s, self.t, self.k
        out: set = set()
        i = a
        while i < b:
            if _in(i, skip) or k[i] not in "isdy":
                i += 1
                continue
            if k[i] == "i":
                _, j = s.dotted(i)
                chain = [t[x] for x in range(i, j) if k[x] == "i"]
                while t[j] in ("[", "(") and self.m[j] > j and (t[j] == "[" or chain[-1] in _READERS):
                    chain += [t[x] for x in range(j, self.m[j]) if k[x] == "s"]
                    nxt = self.m[j] + 1
                    if t[nxt] in (".", "?.", "->") and k[nxt + 1] == "i":
                        more, j = s.dotted(nxt + 1)
                        chain += more.split(".")
                    else:
                        j = nxt
                        break
            else:
                text = t[i] if k[i] != "d" else " ".join(p for _, p in s.parts.get(i, ()))
                chain, j = [text[:120]], i + 1
                if " " in text.strip():              # a message, not a name
                    i = j
                    continue
            words = set().union(*(words_of(c) for c in chain)) if chain else set()
            got = set()
            if words & _CSRF:
                got.add("csrf")
            if words & _MAYBE:
                out.add("maybe")
            if words & {"ip", "rate", "limit", "attempts", "throttle"}:
                got.add("limit")
            root = self.vars.get(chain[0])
            typed = bool(words & _INPUT or _INPUT_NAMES & set(chain)) and not words & _CARRIER and not (words & {"api"} and "key" in words)
            if not got:
                if typed and len(chain) > 1:
                    got.add("input")
                else:
                    if words & _ROLE:
                        got |= {"role", "who"}
                    if words & _WHO and "agent" not in words or "key" in words and words & {"api", "x"} or {"current", "user"} <= words:
                        got.add("who")
                    if words & _TENANT:
                        got.add("tenant")
            if root == {"config"}:
                got = set()
            elif root is not None and len(chain) <= 3:
                got = (got - {"who", "role"} if root == {"input"} else got) | root
            elif not got and k[i] == "i" and t[j] == "(" and self.depth < MAX_HOPS and not _WORD.match(t[i]):
                target = self.judge.resolve(self.body, j - 1, i)
                if target is not None:
                    got = _Walk(self.judge, target, MAX_HOPS).facets(target.a, min(target.b, target.a + 400)) & {"who", "role", "csrf", "tenant"}
            out |= got
            i = max(j, i + 1)
        return out

    def truth(self, a: int, b: int, depth: int = 0) -> tuple:
        """``(True, False or None, facets)`` of a condition for a request without a login."""
        s, t, k, m = self.s, self.t, self.k, self.m
        while b > a and t[b - 1] in (";", "{"):
            b -= 1
        while a < b and t[a] in ("(", "await") and (t[a] == "await" or m[a] == b - 1):
            a, b = a + 1, b - (t[a] == "(")
        if a >= b or depth > 12 or b - a > 400:
            return None, set()
        facets = self.facets(a, b)
        for seps, stop in ((("||", "or"), True), (("&&", "and"), False)):
            parts = self.cut(a, b, seps)
            if len(parts) > 1:
                values = [self.truth(x, y, depth + 1)[0] for x, y in parts]
                return (stop if stop in values else None if None in values else not stop), facets
        if t[a] in ("!", "not") and k[a] in "ip":
            return _not(self.truth(a + 1, b, depth + 1)[0]), facets
        if t[a] in ("true", "True"):
            return True if b - a == 1 else None, facets
        if t[a] in ("false", "False", "null", "None", "nil") and b - a == 1:
            return False, facets
        if t[a] == "let" and self.lang == "rs":
            return (False if facets & {"who", "role"} else None), facets
        level = [x for x in range(a, b) if s.up[x] == s.up[a] and (k[x] == "p" or t[x] in ("is", "in", "not"))]
        for x in level:
            op = t[x]
            if op in ("==", "===", "!=", "!==") or op == "is" and k[x] == "i" and self.lang == "py":
                right = x + 1 + (op == "is" and t[x + 1] == "not")
                differs = op in ("!=", "!==") or right == x + 2
                sides = ((a, x), (right, b))
                empty = next((n for n, (p, q) in enumerate(sides) if q - p == 1 and (t[p] in _EMPTY or k[p] == "s" and t[p] in ("", "undefined"))), -1)
                if empty >= 0:
                    here = self.present(*sides[1 - empty])
                    return (None if here is None else here if differs else not here), facets
                if any(q - p == 1 and t[p] in ("true", "True") for p, q in sides):
                    n = next(n for n, (p, q) in enumerate(sides) if q - p == 1 and t[p] in ("true", "True"))
                    here = self.truth(*sides[1 - n], depth + 1)[0]
                    return (_not(here) if differs else here), facets
                if "csrf" in facets or not any(self.facets(p, q) & {"who", "role"} for p, q in sides):
                    return None, facets
                return differs, facets
            if op in ("in", "not") and k[x] == "i" and x > a:
                known = facets & {"who", "role"} and "csrf" not in facets
                return ((op == "not") if known else None), facets
            if op in ("<", ">") or op == "?":
                return None, facets
        return self.present(a, b), facets

    def cut(self, a: int, b: int, seps: tuple) -> list:
        out, start, i = [], a, a
        while i < b:
            if self.t[i] in seps and self.k[i] in "ip":
                out.append((start, i))
                start = i + 1
            i = self.m[i] + 1 if self.m[i] > i else i + 1
        return [r for r in (*out, (start, b)) if r[1] > r[0]]

    def present(self, a: int, b: int):
        """Whether a value is there for a request without a login: False for a session, None when it says nothing."""
        t, k = self.t, self.k
        facets = self.facets(a, b)
        if "csrf" in facets or not facets & {"who", "role"}:
            return None
        names = [t[i] for i in range(a, b) if k[i] == "i"]
        flat = {n.replace("_", "").replace("?", "").lower() for n in names}
        words = set().union(*(words_of(n) for n in names)) if names else set()
        if flat & _ABSENT or words & {"empty", "guest", "anonymous", "blank"}:
            return True
        if words & _MAYBE or {"err", "error"} & flat:
            return None
        return False


def _in(i: int, ranges) -> bool:
    return any(a <= i < b for a, b in ranges)


def guard(res, shown: str, level: str, name: str, verdict, kind: str = "") -> Guard:
    """The guard ``name``: its body decides, then its name; ``unknown`` when neither does."""
    named = kind or kind_of(name.split("(")[0])
    shown = clip(shown, 120)
    if verdict is None:
        return Guard(shown, level, named, "name" if named != "other" else "")
    flagged = verdict.kind == "open" and (named in ("auth", "role") or verdict.flaw == "goes on after refusing")
    if verdict.protects:
        return Guard(shown, level, verdict.kind, verdict.by, verdict.why, verdict.at)
    if verdict.kind in ("csrf", "tenant", "open", "input"):
        if flagged:
            res.flaws.setdefault(verdict.at, (name, verdict.why, verdict.flaw))
        return Guard(shown, level, verdict.kind if verdict.kind in ("csrf", "tenant") else "other", "body", verdict.why, verdict.at)
    if named == "other":
        named = "unknown" if verdict.refuses else "other"
    return Guard(shown, level, named, "name" if named not in ("other", "unknown") else "body", verdict.why, verdict.at)
