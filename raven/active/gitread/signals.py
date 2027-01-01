"""Which part of a change matters for security, and why: guards, checks, escaping, dangerous calls, permissions, versions.

A change is compared as facts, not as lines: the named things on the removed side against those on the added side. What
is on both sides was only moved or formatted and says nothing. Comments hold no facts. All of it goes by names and
shapes, so a signal is a reason to read a place, never a verdict.
"""
from __future__ import annotations

import re
from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass
from functools import lru_cache

from ...analyzers.base import clip
from ...analyzers.secrets import scan_secrets
from ...security.redaction import redact
from ..routes.lex import Src
from ..routes.model import kind_of
from .code import _NO_FUNC, words


@dataclass(frozen=True)
class Fact:
    kind: str                       # guard | public | check | escape | limit | sink
    name: str
    args: str                       # source text of the arguments or of the condition
    line: int
    note: str = ""                  # class of a check, kind of a sink


@dataclass
class Signal:
    kind: str                       # guard_removed, check_added, sink_changed, ...
    weight: float
    text: str
    line: int = 0                   # in the new version, or in the old one for something removed
    name: str = ""
    note: str = ""


# ── names ────────────────────────────────────────────────────────────────────

_ESCAPE = frozenset("""escape escaped escaper sanitize sanitise sanitizer sanitized sanitised sanitizes purify purifier bleach basename realpath canonicalize
    canonicalise htmlspecialchars htmlentities striptags strip_tags escapeshellarg escapeshellcmd parameterize redact mask encodeuricomponent escapehtml""".split())
_ESCAPE_NAME = re.compile(r"(?:^|[._])quote(?:_?(?:meta|ident|identifier|literal|arg|plus))?$|(?:filepath|path)\.(?:clean|islocal|base)$|securejoin|safe_?join|secure_filename|prepare$|esc_(?:html|attr|url|sql|js|like|textarea)\w*$|wp_kses\w*$|"
                          r"(?:url|html|uri)\w*encode|encode(?:forhtml|forjavascript|uri)\w*|addslashes|real_escape_string$|strip_?tags", re.I)
_CHECK_NAME = frozenset("validate validates validated validator verify verifies verified verifier assert ensure ensures enforce".split())
_LIMIT = re.compile(r"maxbytesreader|limitreader|maxbodysize|bodylimit|ratelimit\w*|rate_limit\w*|throttle\w*|limiter", re.I)
# A call guards when its name asks something about the caller. "principalForToken" only looks somebody up, "NewGuardedClient" builds something.
_ASKS = frozenset("""require required requires ensure ensures check checks verify verifies protect authorize authorized authorise authorised authenticate authenticated cannot
    allow allows allowed permit permits permitted must enforce enforces assert deny denies denied owns restrict restricted validate""".split())
_STATES = frozenset("is has in can may".split())
_STANDING = frozenset("admin owner authenticated authorized authorised member staff superuser role roles permission permissions granted logged loggedin signedin access user".split())
_ALONE = frozenset("auth authz admin acl can may policy".split())
_BY_VALUE = frozenset("require required requires ensure check verify protect authenticate authorize authenticated authorized is has must only".split())
_GUARD_OF = frozenset("auth authn authz jwt role roles admin permission permissions login session".split())
_LEADS_CALL = frozenset("return await new typeof void yield throw else case default in of async delete do static get set extends instanceof export public private protected readonly override".split())
_PUBLIC_NAME = re.compile(r"(?:^|\.)(?:csrf_exempt|allowany|allowanonymous|permitall|login_exempt|skip_?auth|no_?auth|isauthenticatedorreadonly|skip_before_action|skip_forgery_protection|publicroute)$", re.I)

SINKS = {
    "command": r"exec\.command(?:context)?|os\.(?:system|popen)|subprocess\.\w+|(?:child_process\.|cp\.)?(?:exec|spawn|execfile)(?:sync)|child_process\.\w+|execa|shell_exec|passthru|proc_open|pcntl_exec|"
               r"(?:getruntime|runtime)\.exec|processbuilder|process\.start|command\.new|create_subprocess_\w+|syscall\.exec|open3\.\w+",
    "sql": r"(?:\w+\.)*(?:query|queryrow|querycontext|queryrowcontext|execcontext|execute|executemany|executequery|executeupdate|executeraw|queryraw|executerawunsafe|queryrawunsafe|createquery|createnativequery|"
           r"whereraw|selectraw|orderbyraw|havingraw|fromsqlraw|executesqlraw|find_by_sql|get_results|get_var|get_row|rawquery|execsql)|(?:\w+\.)*(?:db|tx|conn|cursor|cr|stmt|pool|knex|sequelize|connection)\.(?:exec|raw)",
    "file": r"os\.(?:open|openfile|readfile|writefile|create|remove|removeall|mkdirall|rename|symlink|unlink|rmdir)|ioutil\.\w*file|(?:fs|fsp|promises)\.\w*(?:file|stream|unlink|rm|readdir|rename|stat)\w*|readfile|"
            r"file_get_contents|file_put_contents|fopen|unlink|move_uploaded_file|(?:\w+\.)?(?:sendfile|send_file|send_from_directory|servefile)|fileresponse|(?:new\s)?file(?:input|output)stream|files\.\w+|"
            r"shutil\.\w+|(?:\w+\.)?extractall|open|file\.(?:read|open|write|delete|join)|include|include_once|require_once",
    "code": r"eval|new_function|vm\.runin\w+|pickle\.loads?|yaml\.load|yaml\.unsafe_load|unserialize|marshal\.load|(?:\w+\.)?readobject|objectinputstream|render_template_string|create_function|instance_eval|class_eval|"
            r"constantize|jsonpickle\.decode|(?:\w+\.)?parseexpression|template\.fromstring",
    "html": r"document\.write(?:ln)?|(?:\w+\.)*insertadjacenthtml|template\.(?:html|js|url|htmlattr)|(?:\w+\.)*html_safe|html\.raw|mark_safe|markup|(?:\w+\.)*setinnerhtml",
    "fetch": r"requests\.\w+|httpx\.\w+|http\.(?:get|post|head|newrequest|newrequestwithcontext)|(?:\w+\.)*urlopen|fetch|axios(?:\.\w+)?|got|curl_exec|curl_init|resttemplate\.\w+|httpclient\.\w+|net\.(?:dial|dialtimeout)|open-uri|"
             r"faraday\.\w+|wp_remote_\w+",
    "redirect": r"(?:\w+\.)*(?:redirect|sendredirect|redirect_to|redirecttoaction|wp_redirect)|(?:http\.)?redirect|redirectresponse|httpresponseredirect",
}
_SINKS = [(kind, re.compile(rx, re.I)) for kind, rx in SINKS.items()]
SINK_TEXT = {"command": "starts a program", "sql": "runs a database query", "file": "opens or changes a file", "code": "runs or rebuilds code or objects",
             "html": "writes unescaped HTML", "fetch": "requests an address", "redirect": "redirects"}
_BUILDS = frozenset(("sprintf", "format", "fmt", "concat", "join", "interpolate"))

# ── conditions ───────────────────────────────────────────────────────────────

_EXITS = frozenset("""return raise throw abort panic die exit redirect deny reject fail halt forbidden unauthorized badrequest notfound continue break
    redirect_to head respond_error senderror http_error bail""".split())
_PLUMBING = frozenset("err error errors e ex ok nil null none undefined is not and or res result true false len length".split())
_CLASSES = (                         # the first that fits names the check
    ("who", frozenset("""owner ownership tenant org organization organisation workspace team member membership role roles permission permissions perm admin staff auth authenticated authorized
        authorised login session csrf xsrf origin referer referrer signature hmac nonce principal password jwt scope scopes acl policy can cannot actor caller uid""".split())),
    ("path", frozenset("traversal abs isabs realpath basename symlink islocal dotdot canonical".split())),
    ("address", frozenset("host hostname scheme protocol loopback private internal redirect domain url uri ip cidr blocklist".split())),
    ("size", frozenset("len length size count max maximum limit limits quota depth bytes exceeds".split())),
    ("input", frozenset("""valid invalid validate match matches regex regexp pattern test allowed allow allowlist whitelist denylist blacklist type isinstance typeof contains includes has
        prefix startswith endswith suffix extension mime numeric integer digit isdigit""".split())),
)
_PATHS = frozenset("path dir directory root filename filepath rel relative folder".split())
_CARRIERS = frozenset("request req header headers cookie cookies expected csrf bearer".split())
_PARTS = frozenset("prefix startswith contains includes clean".split())
CHECK_TEXT = {"who": "who asks (owner, tenant, role, session or origin)", "path": "a file path", "address": "an address or host", "size": "a size or count", "input": "the form of an input"}


def _condition(s: Src, i: int) -> tuple:
    """``(first, behind the last token, first token of the guarded code)`` of the condition at ``if``."""
    t, j = s.t, i + 1
    if s.lang in ("js", "java", "php", "cs") and t[j] == "(" and s.m[j] > j:
        return j + 1, s.m[j], s.m[j] + 1 + (t[s.m[j] + 1] == "{")
    first = j
    stop = min(s.n, i + 120)
    while j < stop:
        if s.k[j] == "p" and t[j] == ("{" if s.lang in ("go", "rs") else ":") and s.lang != "rb" and j > i + 1:
            return first, j, j + 1
        if t[j] == ";" and s.lang == "go":
            first = j + 1                                  # if x := f(); x != nil {
        if s.lang == "rb" and (s.first[j] or t[j] == "then"):
            return i + 1, j, j + (t[j] == "then")
        j = s.m[j] + 1 if s.m[j] > j and t[j] != "{" else j + 1
    return i + 1, min(s.n, i + 20), min(s.n, i + 20)


def _class_of(s: Src, a: int, b: int) -> str:
    """What a condition is about, or an empty string for plain plumbing such as ``err != nil``."""
    have: set = set()
    dots = False
    past = a
    for i in range(a, min(b, a + 80)):
        if i < past:
            continue
        if s.t[i] == "errors" and s.t[i + 1] == "." and s.m[i + 3] > i:
            past = s.m[i + 3] + 1                          # Go: which error it was
        elif s.k[i] == "i":
            have |= words(s.t[i]) | {s.t[i].lower()}
        elif s.k[i] in "sdr":
            dots |= ".." in s.t[i]
    if not have - _PLUMBING:
        return ""
    if "token" in have and have & _CARRIERS:
        return "who"
    if dots or have & _PATHS and have & _PARTS:
        return "path"
    kind = next((name for name, ws in _CLASSES if have & ws), "")
    if kind == "size" and not any(s.t[i] in ("<", ">") for i in range(a, b)):
        kind = ""
    return kind


# ── facts ────────────────────────────────────────────────────────────────────

@lru_cache(20_000)
def _name_kind(name: str) -> str:
    """``guard``, ``public``, ``marker`` (opens access when it stands as a decorator), ``escape``, ``check``, ``limit``, ``sink:<kind>`` or nothing, for the name of something that is called."""
    last = name.rpartition(".")[2]
    have = words(last) | {last.lower()}
    if _PUBLIC_NAME.search(name):
        return "public"
    if last in ("EscapedPath", "IsPermission"):            # Go: the form of an address, the kind of an error
        return ""
    if have & _ESCAPE or _ESCAPE_NAME.search(name):
        return "escape"
    low = name.lower()
    for kind, rx in _SINKS:
        if rx.fullmatch(low):
            return "sink:" + kind
    if _LIMIT.search(last):
        return "limit"
    if have & _CHECK_NAME and not have & {"test", "mock"}:
        return "guard" if kind_of(last) in ("auth", "role") else "check"
    got = kind_of(last)
    return "guard" if got in ("auth", "role") else "marker" if got == "public" else ""


@lru_cache(20_000)
def _asks(name: str) -> bool:
    have = words(name.rpartition(".")[2])
    return bool(have & _ASKS) or bool(have & _STATES and have & _STANDING) or len(have) == 1 and bool(have & _ALONE)


def _by_value(name: str) -> bool:
    have = words(name)
    return bool(have & _BY_VALUE) or "guard" in have and bool(have & _GUARD_OF)


_DEFINES = frozenset("def function func fn class interface type struct fun new import from package use trait enum record".split())


def _stops(s: Src, i: int, body: int) -> bool:
    """Does the code behind the condition at ``i`` leave, refuse or skip?"""
    t, end = s.t, min(s.n, body + 40)
    if t[body - 1] == "{" and s.m[body - 1] > 0:
        end = min(end, s.m[body - 1])
    elif s.lang == "py":
        col = s.col(i)
        end = next((j for j in range(body, end) if s.first[j] and s.col(j) <= col), end)
    elif s.lang == "rb":
        end = next((j for j in range(body, end) if t[j] in ("end", "else", "elsif")), end)
    else:
        end = next((j + 1 for j in range(body, end) if t[j] == ";"), end)
    return any(s.k[j] == "i" and t[j].lower() in _EXITS or s.k[j] == "n" and t[j] in ("400", "401", "403", "404", "413", "422") for j in range(body, end))


def _tokens_on(s: Src, lines):
    """Indices of the tokens that begin on these lines."""
    for line in sorted(lines):
        if 0 < line <= len(s._nl) + 1:
            i, stop = bisect_left(s.pos, s._nl[line - 2] + 1 if line > 1 else 0, 0, s.n), s._nl[line - 1] if line <= len(s._nl) else len(s.text)
            while i < s.n and s.pos[i] < stop:
                yield i
                i += 1


def facts(s: Src, lines=None) -> list:
    """Facts of the tokens on ``lines`` (all when None)."""
    out, t, k = [], s.t, s.k
    for i in range(s.n) if lines is None else _tokens_on(s, lines):
        if k[i] != "i":
            continue
        x = t[i]
        if x in ("if", "elif", "unless", "guard"):
            a, b, body = _condition(s, i)
            what = _class_of(s, a, b)
            if what and _stops(s, i, body):
                out.append(Fact("check", "if", s.raw(a, b, 200), s.line(i), what))
            continue
        if t[i - 1] in (".", "->", "::", "?.") and i and k[i - 1] == "p" and t[i + 1] != "(":
            continue
        if t[i + 1] in (".", "->", "::", "?."):
            j = i
            while t[j + 1] in (".", "->", "::", "?.") and k[j + 2] == "i":
                j += 2
            if t[j + 1] == "(" or k[j] != "i" or j == i:
                continue                                   # its last part is looked at when the loop comes to it
            name, end = ".".join(t[i:j + 1:2]), j
        else:
            name, end = s.before(i)[0] or x, i
        first = s.before(end)[1] if end == i else i
        prev = t[first - 1] if first else ""
        if prev in _DEFINES and prev != "new" or len(name) > 160 or x in _NO_FUNC and x not in ("require", "include"):
            continue
        called = t[end + 1] == "(" and k[end + 1] == "p"
        if s.lang == "go" and called and prev == ")" and s.m[first - 1] > 0 and t[s.m[first - 1] - 1] == "func":
            continue                                       # func (s *T) Name(
        if s.lang == "js" and k[first - 1] == "i" and first and prev not in _LEADS_CALL:
            continue                                       # words of a page between JSX tags
        deco = prev == "@" or prev in ("#[", "[") and s.lang in ("cs", "php", "rs") and s.first[first - 1]
        passed = not called and prev in ("(", ",", "[") and t[end + 1] in (")", ",", "]") and k[first - 1] == "p"
        macro = s.lang == "rb" and s.first[first] and not called
        if not (called or deco or passed or macro):
            if x.lower() == "innerhtml" or x == "dangerouslySetInnerHTML":
                out.append(Fact("sink", name, s.raw(end + 1, min(s.n, end + 30), 160), s.line(i), "html"))
            continue
        kind = _name_kind(name)
        if not kind or kind == "marker" and not deco or kind == "guard" and not (deco or macro or (_asks if called else _by_value)(name)) or passed and kind not in ("guard", "public"):
            continue
        kind = "public" if kind == "marker" else kind
        close = s.m[end + 1] if called and s.m[end + 1] > 0 else end + 1
        args = s.raw(end + 2, close, 300) if called else s.raw(end + 1, next((j for j in range(end + 1, min(s.n, end + 40)) if s.first[j]), end + 1), 200) if macro else ""
        if kind.startswith("sink:"):
            kind, note = "sink", kind[5:]
            inner = range(end + 2, close)
            if not any(k[j] in "id" for j in inner):
                continue                                   # only fixed values
            if note == "sql" and any(k[j] == "d" or t[j] in ("+", "%") and k[j] == "p" or s.lang == "php" and t[j] == "." or t[j].lower() in _BUILDS and k[j] == "i" for j in inner):
                note = "sql, built from parts"
            out.append(Fact(kind, name, args, s.line(i), note))
        else:
            out.append(Fact(kind, name, args, s.line(i)))
    return out


# ── rewrites ─────────────────────────────────────────────────────────────────

# (what, unsafe form, safe form that replaces it or None when its absence is enough, CWE)
REWRITES = [(what, re.compile(weak), safe and re.compile(safe), cwe) for what, weak, safe, cwe in (
    ("a command line given to a shell", r"shell\s*=\s*True|\bos\.(?:system|popen)\(|[\"'](?:/bin/)?(?:ba)?sh[\"']\s*,\s*[\"']-c[\"']|\bshell_exec\(|child_process\.exec\(|\bexecSync\(",
     r"shell\s*=\s*False|subprocess\.\w+\(\s*\[|execFile|spawn|escapeshellarg|shlex|[Cc]ommand(?:Context)?\(", "CWE-78"),
    ("objects rebuilt from untrusted data", r"yaml\.(?:load\((?!.*Safe)|unsafe_load|full_load)|pickle\.loads?\(|\bunserialize\((?!.*allowed_classes)|Marshal\.load\b|YAML\.load\b|ObjectInputStream",
     r"safe_load|SafeLoader|json|allowed_classes|ObjectInputFilter", "CWE-502"),
    ("output marked as safe HTML", r"\|\s*safe\b|\bmark_safe\(|\.html_safe\b|<%=\s*raw\b|\{!!|template\.HTML\(|@Html\.Raw", None, "CWE-79"),
    ("HTML written without escaping", r"\.innerHTML\s*\+?=|dangerouslySetInnerHTML|\bv-html\b|<%-|document\.write\(|\{\{\{",
     r"textContent|innerText|DOMPurify|[Ss]anitiz|[Ee]scape|<%=|\{\{|createElement", "CWE-79"),
    ("a secret compared with an ordinary comparison", r"(?i)(?:token|secret|signature|hmac|digest|password|hash|nonce|mac)\w*\)?\s*(?:[!=]==?)\s*(?!(?:nil|null|None|undefined|[\"']{2}|0)\b)|(?:bytes\.Equal|strcmp)\(",
     r"compare_digest|timingSafeEqual|hash_equals|ConstantTimeCompare|hmac\.Equal|secure_compare|MessageDigest\.isEqual|FixedTimeEquals", "CWE-208"),
    ("a weak hash", r"(?i)\b(?:md5|sha1)\b", r"(?i)sha-?(?:256|384|512)|sha3|blake|bcrypt|argon|scrypt|password_hash", "CWE-328"),
    ("predictable random numbers", r"Math\.random\(|\brandom\.(?:random|randint|choice|choices|randrange)\(|\bmath/rand\b|\bmt_rand\(|\brand\(|\buniqid\(|new Random\(",
     r"crypto|secrets\.|SystemRandom|random_bytes|random_int|SecureRandom|randomUUID|OsRng", "CWE-338"),
    ("certificates not checked", r"verify\s*=\s*False|InsecureSkipVerify:\s*true|rejectUnauthorized:\s*false|CURLOPT_SSL_VERIFYPEER\s*(?:=>|,)\s*(?:false|0)|VERIFY_NONE|danger_accept_invalid_certs\(true\)|NODE_TLS_REJECT_UNAUTHORIZED",
     None, "CWE-295"),
    ("SQL put together from text", r"(?i)[\"'`][^\"'`\n]{0,300}\b(?:select\b.+\bfrom|insert\s+into|update\b.+\bset|delete\s+from|where|order\s+by)\b[^\n]{0,300}(?:[\"'`]\s*(?:\+|\.|%|\|\|)|\$\{|\{\w|%[sdv]|\$\w)",
     r"\?|\$\d|%s[^\n]*\]|:\w+|@\w+|bind|prepare", "CWE-89"),
    ("any origin allowed", r"(?i)(?:allow[-_]?(?:ed)?[-_]?origins?\w*[\"']?\s*[:=,(]\s*\[?\s*[\"']\*|origin:\s*(?:true|[\"']\*))", None, "CWE-942"),
    ("files open to every user", r"\b0?o?(?:777|666)\b(?=\s*[,)])", r"\b0?o?[67][04][04]\b", "CWE-732"),
    ("external entities in XML", r"resolve_entities\s*=\s*True|LIBXML_NOENT|FEATURE_SECURE_PROCESSING,\s*false", None, "CWE-611"),
    ("signature of a token not checked", r"(?i)verify_signature[\"']?\s*:\s*False|\balg(?:orithm)?s?[\"']?\s*[:=]\s*\[?\s*[\"']none|jwt\.decode\((?!.*(?:algorithms|verify))|ParseUnverified", r"(?i)algorithms|jwt\.verify|verify", "CWE-347"),
    ("a check switched off", r"(?i)csrf(?:_?protection)?[\"']?\s*(?:[:=]|=>)\s*(?:false|off|none)|csrf\(\)\.disable\(|@csrf_exempt|permission_classes\s*=\s*\[\s*(?:AllowAny)?\s*\]|auth\s*=\s*[\"'](?:none|public)[\"']|__return_true",
     None, "CWE-862"),
)]


def rewrites(old: list, new: list) -> list:
    """Signals for an unsafe form that was replaced by a safe one, or the other way round."""
    a, b, out = ("\n".join(x[:400] for x in rows)[:60_000] for rows in (old, new)), None, []
    a, b = a
    for what, weak, safe, cwe in REWRITES:
        was, now = weak.search(a), weak.search(b)
        mild = 2 * (cwe in ("CWE-328", "CWE-338"))             # often a cache key or a retry delay
        if was and not now and b and (safe is None or safe.search(b) and not safe.search(a)):
            out.append(Signal("hardened", 6 - mild, f"{what}: gone in the new version", 0, what, cwe))
        elif now and not was and (a if safe is None else safe.search(a) and not safe.search(b)):
            out.append(Signal("weakened", 8 - 2 * mild, f"{what}: new in the new version", 0, what, cwe))
    return out


# ── signals ──────────────────────────────────────────────────────────────────

_CHECK_WEIGHT = {"who": (5, 7), "path": (5, 6), "address": (4, 5), "input": (3, 3), "size": (2, 2), "": (3, 3)}      # added, removed
_WEIGHT = {"guard": (7, 9), "escape": (6, 7), "limit": (2, 3), "public": (8, 5), "sink": (2, 1)}


_FIXED_VALUE = re.compile(r"""["'][^"']{1,200}["']|\b[A-Z]\w*\.[A-Z]\w*|\b[A-Z][A-Z_]{2,}\b""")


def _show(f: Fact) -> str:
    return f"if {f.args}" if f.name == "if" else f"{f.name}({f.args})" if f.args else f.name


def _tight(f: Fact) -> str:
    return "".join(f.args.split())


def compare(removed: list, added: list) -> list:
    """Signals from the facts of the two sides of one function."""
    left, right = defaultdict(list), defaultdict(list)
    for side, rows in ((left, removed), (right, added)):
        for f in rows:
            side[f.kind, f.name].append(f)
    out = []
    for key in dict.fromkeys([*left, *right]):
        kind, name = key
        a, b = left.get(key, []), right.get(key, [])
        same = {_tight(f) for f in a} & {_tight(f) for f in b}
        a, b = [f for f in a if _tight(f) not in same], [f for f in b if _tight(f) not in same]
        if kind == "check" and name == "if":
            for what in dict.fromkeys(f.note for f in a + b):
                x, y = [f for f in a if f.note == what], [f for f in b if f.note == what]
                about = CHECK_TEXT.get(what, "a value")
                if x and y:
                    out.append(Signal("check_changed", _CHECK_WEIGHT[what][0] - 1, f"condition on {about} changed: {_show(x[0])} -> {_show(y[0])}", y[0].line, "if", what))
                elif y:
                    out.append(Signal("check_added", _CHECK_WEIGHT[what][0], f"new check of {about}: {_show(y[0])}", y[0].line, "if", what))
                elif x:
                    out.append(Signal("check_removed", _CHECK_WEIGHT[what][1], f"check of {about} is gone: {_show(x[0])}", x[0].line, "if", what))
            continue
        if not a and not b:
            continue
        note = (b or a)[0].note
        if a and b:
            if kind == "sink":
                was, now = (any("built" in f.note for f in rows) for rows in (a, b))
                text = f"{_show(a[0])} -> {_show(b[0])}"
                out.append(Signal("sink_changed", 6 if was and not now else 7 if now and not was else 3, f"arguments of a call that {SINK_TEXT[note.partition(',')[0]]} changed: {text}", b[0].line, name, note))
            elif kind == "guard":
                other = {x for f in a for x in _FIXED_VALUE.findall(f.args)} != {x for f in b for x in _FIXED_VALUE.findall(f.args)}
                out.append(Signal("permission_changed", 6 if other else 2, f"arguments of a guard changed: {_show(a[0])} -> {_show(b[0])}", b[0].line, name))
            elif kind != "public":
                out.append(Signal(kind + "_changed", 3, f"{_show(a[0])} -> {_show(b[0])}", b[0].line, name))
            continue
        gone = not b
        f = (a or b)[0]
        weight = (_WEIGHT.get(kind) or _CHECK_WEIGHT[""])[gone]
        if kind == "sink":
            weight += 3 * ("built" in note and not gone)
            text = f"{'removed' if gone else 'new'} call that {SINK_TEXT[note.partition(',')[0]]}{' with text put together at run time' if 'built' in note else ''}: {_show(f)}"
        else:
            what = {"guard": "guard", "escape": "escaping or cleaning", "limit": "limit", "public": "marker that opens access", "check": "validation call"}[kind]
            text = f"{what} {'is gone' if gone else 'added'}: {_show(f)}"
        out.append(Signal(f"{kind}_{'removed' if gone else 'added'}", weight, text, f.line, name, note))
    return out


# ── dependencies and tests ───────────────────────────────────────────────────

MANIFEST = re.compile(r"(?:^|/)(?:package\.json|go\.mod|requirements[\w.-]*\.(?:txt|in)|constraints\.txt|pyproject\.toml|setup\.(?:py|cfg)|Pipfile|Gemfile|[\w.-]+\.gemspec|composer\.json|Cargo\.toml|pom\.xml|"
                      r"build\.gradle(?:\.kts)?|libs\.versions\.toml|[\w.-]+\.csproj|Directory\.Packages\.props|(?:[\w.-]*\.)?Dockerfile(?:\.[\w.-]+)?)$")
LOCK = re.compile(r"(?:^|/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|npm-shrinkwrap\.json|go\.sum|Gemfile\.lock|composer\.lock|Cargo\.lock|poetry\.lock|uv\.lock|Pipfile\.lock|[\w.-]+\.lock)$")
_VERSION = r"v?\d+(?:\.\d+){0,4}(?:[-+.][\w.+-]{1,60})?"
_PIN = re.compile(rf"""^\s*(?:FROM\s+(?P<img>[\w./:-]+?)(?::(?P<tag>[\w.-]+))?(?:@sha256:\w+)?(?:\s+AS\s+\w+)?\s*$
    |(?:require\s+)?(?P<go>[\w-]+(?:\.[\w-]+)+/[\w./~-]+)\s+(?P<gov>{_VERSION})
    |gem\s+["'](?P<gem>[\w-]+)["']\s*,\s*["'][~<>=\s]*(?P<gemv>{_VERSION})
    |["'](?P<js>@?[\w./-]{{1,120}})["']\s*:\s*["'][\^~<>=\s]*(?P<jsv>{_VERSION})
    |<PackageReference\s+Include="(?P<cs>[\w.-]+)"\s+Version="(?P<csv>{_VERSION})"
    |["']?(?P<py>[A-Za-z][\w.-]{{0,100}})(?:\[[\w,\s-]*\])?\s*(?:[=~<>!]=|=\s*["']|=\s*\{{\s*version\s*=\s*["'])[\^~<>=\s]*(?P<pyv>{_VERSION}))""", re.X | re.I)


def _pins(rows: list) -> dict:
    out = {}
    for row in rows[:3_000]:
        m = _PIN.match(row[:400])
        if m:
            got = [(m[a], m[b]) for a, b in (("img", "tag"), ("go", "gov"), ("gem", "gemv"), ("js", "jsv"), ("cs", "csv"), ("py", "pyv")) if m[a] and m[b]]
            if got and got[0][0].lower() not in ("version", "node", "engines", "go", "python", "requires-python"):
                out[got[0][0]] = got[0][1]
    return out


def _order(version: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d{1,9}", version.split("+")[0])[:5])


def dependencies(old: list, new: list) -> list:
    """Signals for changed versions in a manifest."""
    a, b, out = _pins(old), _pins(new), []
    for name in a.keys() & b.keys():
        if a[name] != b[name]:
            down = _order(b[name]) < _order(a[name])
            out.append(Signal("dependency_downgraded" if down else "dependency_changed", 5 if down else 2, f"{clip(name, 100)} {a[name]} -> {b[name]}", 0, clip(name, 100)))
    return sorted(out, key=lambda s: (-s.weight, s.name))


WEAKNESS = re.compile(r"""(?ix)(?P<w>path.?travers|directory.?travers|\btravers|(?:sql|command|code|template|header|crlf|log|ldap|xpath|prompt|shell|host|html|script).?inject|injection|\bxss\b|\bxxe\b|\bssrf\b|\bcsrf\b|\bidor\b|\brce\b|
    redos|prototype.?pollut|open.?redirect|bypass|unauthori[sz]|unauthenticat|forbidden|forged?\b|spoof|smuggl|privilege|escalat|other.?(?:user|tenant|account)|cross.?tenant|another.?(?:user|tenant|account)|
    symlink|zip.?slip|zip.?bomb|malicious|untrusted|hostile|overflow|out.?of.?bounds|use.?after.?free|deserial|unsafe|leak|constant.?time|timing|replay|clickjack|cache.?poison|cve.?\d{4}|ghsa.?\w{4}|permission.?denied|not.?allowed|escape)""")
_TEST_NAME = re.compile(r"""(?x)^\s*(?:@\w+\s+)*(?:(?:async\s+)?def\s+(test\w{1,160})|func\s+(Test\w{1,160}|Fuzz\w{1,160})\(|(?:it|test|describe|context|specify|scenario)(?:\.\w+)?\s*\(?\s*["'`]([^"'`\n]{1,200})
    |(?:public\s+)?(?:async\s+)?(?:void|Task|function|fun|fn)\s+[`]?([\w ]{3,160})|name:\s*"([^"\n]{1,160})"|t\.Run\("([^"\n]{1,160})")""")


def _spaced(name: str) -> str:
    return " ".join(re.sub(r"(?<=[a-z0-9])(?=[A-Z])|_", " ", name).split())


def tests(old: list, new: list, at: int) -> list:
    """Signals for tests whose name speaks of a weakness."""
    def names(rows):
        out = {}
        for i, row in enumerate(rows[:5_000]):
            m = _TEST_NAME.match(row[:400])
            name = next((g for g in m.groups() if g), "") if m else ""
            w = WEAKNESS.search(_spaced(name)) if name else None
            if w:
                out.setdefault(name, (w["w"].lower(), i))
        return out
    a, b = names(old), names(new)
    return ([Signal("test_added", 4, f"new test names a weakness ({w}): {name}", at + i, clip(name, 120), w) for name, (w, i) in b.items() if name not in a]
            + [Signal("test_removed", 3, f"a test that names a weakness is gone ({w}): {name}", 0, clip(name, 120), w) for name, (w, _) in a.items() if name not in b])[:20]


# ── words of a commit message ────────────────────────────────────────────────

NAMED = re.compile(r"""(?ix)\b(?:cve-\d{4}-\d+|ghsa(?:-\w{4}){3}|cwe-\d+|security|secur(?:e|ing)|vuln\w*|exploit\w*|xss|csrf|ssrf|sqli|xxe|idor|rce|redos|inject(?:ion|ed)|travers\w+|bypass\w*|spoof\w*|smuggl\w+|
    privilege\w*|escalat\w+|unauthori[sz]ed|unauthenticated|sanitiz\w+|sanitis\w+|harden\w*|hijack\w*|forg(?:e|ed|ery)|toctou|symlink\w*|redact\w*|malicious|attacker\w*|hostile|untrusted|leak\w*|disclos\w+)\b""")


# ── text that is shown ───────────────────────────────────────────────────────

def safe_text(text: str, limit: int = 300) -> str:
    """One line of source for a report. A line that holds something shaped like a credential is not shown at all."""
    text = clip(text, limit)
    return "[a credential-shaped value stands here; not shown]" if scan_secrets(text) else redact(text)


def excerpt(old: list, new: list, most: int = 8) -> list:
    """Some changed lines, as a patch shows them."""
    rows = ["- " + x for x in old if x.strip()][:most] + ["+ " + x for x in new if x.strip()][:most]
    if scan_secrets("\n".join(rows)):
        return [r[:2] + safe_text(r[2:], 160) if scan_secrets(r) else r[:2] + "[not shown: near a credential-shaped value]" for r in rows]
    return [r[:2] + redact(" " * min(len(r) - 2 - len(r[2:].lstrip()), 12) + clip(r[2:], 160)) for r in rows]
