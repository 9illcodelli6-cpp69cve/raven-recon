"""A noisy but safe web site: every finding of an injection check here is a false positive.

Each route copies a habit of real applications that looks like a vulnerability to a careless scanner. The
whole Scanner runs against all of them at once, intrusive checks included.
"""
import ast
import html
import itertools
import json
import operator
import random
import re
import secrets
import shlex
import threading
import time
from urllib.parse import quote, unquote

import pytest

from raven.active import registry
from raven.active.engine import Scanner, ScanOptions
from raven.active.http import Req, StopScan

from .lab import Lab, run_check

H = {"Content-Type": "text/html; charset=utf-8"}
T = {"Content-Type": "text/plain"}
J = {"Content-Type": "application/json"}
MODULES = ("sqli", "nosqli", "ssti", "csti", "evali", "cmdi", "xss", "lfi", "xxe")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
esc = html.escape

# What a question-and-answer or documentation site really contains.
ARTICLES = {
    "SQLite quotes": 'sqlite3.OperationalError: near "\'": syntax error, and near "\'"": syntax error with two',
    "MySQL 1064": "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version "
                  "for the right syntax to use near ''alice'' at line 1",
    "SQL Server": "Unclosed quotation mark after the character string ''.",
    "Oracle": "ORA-01756: quoted string not properly terminated",
    "MongoDB": "MongoServerError: unknown operator: $foo. SyntaxError: unterminated string literal in $where",
    "Users file": "The file /etc/passwd starts with root:x:0:0:root:/root:/bin/bash. Traversal: ../../../../../../../../etc/passwd",
    "win.ini": "c:/windows/win.ini and ../../../../../../../../windows/win.ini hold [fonts] and [extensions]",
    "Templates": "Write {{7*7}} or ${7*7} or <%= 7*7 %>; the result is 49",
    "Shell": "echo $((7*7)) prints 49; sleep 3; nslookup example.com",
    "alice in chains": "a band; alice and bob", "red chair": "a chair, item 7", "lamp": "a lamp, item 8",
}


def page(body, title="Site", extra=""):
    return 200, dict(H), (
        f"<!doctype html><html><head><title>{title}</title><meta name=csrf content={secrets.token_hex(16)}>"
        f"<script nonce=\"{secrets.token_urlsafe(12)}\">var boot={{\"t\":{time.time()},\"r\":\"{secrets.token_urlsafe(9)}\"}};</script>"
        f"</head><body>\n<h1>{title}</h1>\n{body}\n<form method=post><input type=hidden name=_token value={secrets.token_urlsafe(18)}>"
        f"</form>\n{extra}<footer>took {random.randint(1, 90)} ms</footer></body></html>")


def listing(hits):
    return f"<p>{len(hits)} results</p>\n<ul>\n" + "".join(
        f"<li>{esc(t)}: {esc(ARTICLES[t])}</li>\n" for t in hits) + "</ul>"


def value(r):
    sent = {**r.query, **(r.json if isinstance(r.json, dict) else {})}
    v = next((sent[k] for k in ("q", "path", "doc") if k in sent), "")
    return v if isinstance(v, str) else json.dumps(v)


def words(v):
    return re.findall(r"[a-z0-9_]+", v.lower())


def text_of(t):
    return f"{t} {ARTICLES[t]}".lower()


def substring(r):
    return page(listing([t for t in ARTICLES if value(r) and value(r).lower() in text_of(t)]), "Search")


def all_words(r):
    return page(listing([t for t in ARTICLES if all(w in words(text_of(t)) for w in words(value(r)))]), "Search")


def long_words(r):
    """Full-text index with a minimum word length, like MySQL and Elasticsearch defaults."""
    return page(listing([t for t in ARTICLES if all(w in text_of(t) for w in words(value(r)) if len(w) > 3)]), "Search")


def any_word(r):
    w = set(words(value(r)))
    hits = sorted((t for t in ARTICLES if w & set(words(text_of(t)))), key=lambda t: -len(w & set(words(text_of(t)))))
    return page(listing(hits), "Search")


def similar(r):
    """"You may also like": depends on the length and the characters of the input."""
    v, names = value(r), list(ARTICLES)
    return page(listing(sorted({names[len(v) % len(names)], names[sum(map(ord, v)) % len(names)],
                                names[len(set(v)) % len(names)]})), "Similar")


OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Eq: operator.eq}


def compute(text):
    """Arithmetic and comparisons, nothing else."""
    def node(n):
        if isinstance(n, ast.Expression):
            return node(n.body)
        if isinstance(n, ast.Constant) and isinstance(n.value, (int, float)):
            return n.value
        if isinstance(n, ast.BinOp) and type(n.op) in OPS:
            return OPS[type(n.op)](node(n.left), node(n.right))
        if isinstance(n, ast.Compare) and len(n.ops) == 1 and type(n.ops[0]) in OPS:
            return OPS[type(n.ops[0])](node(n.left), node(n.comparators[0]))
        if isinstance(n, ast.BoolOp) and isinstance(n.op, ast.And):
            return all(node(v) for v in n.values)
        raise ValueError
    return node(ast.parse(text, mode="eval"))


def calculator(r):
    try:
        return page(f"<p>{esc(value(r))} = <b>{compute(value(r))}</b></p>", "Calculator")
    except (ValueError, SyntaxError, TypeError):
        return page("<p>not a sum</p>", "Calculator")


def inline_sums(r):
    """Notes application that fills in sums inside the text."""
    return page("<p>" + esc(re.sub(r"\b(\d{1,4})\s*\*\s*(\d{1,4})\b", lambda m: str(int(m[1]) * int(m[2])), value(r))) + "</p>", "Notes")


def by_class(r):
    v = value(r)
    for rx, message in ((r"['\"`]", "quotes are not allowed"), (r"[<>]", "no markup please"), (r"[{}$#%]", "odd symbols"),
                        (r"[;|&\n]", "one value only"), (r"\s", "no spaces"), (r"=", "no equals sign")):
        if re.search(rx, v):
            return 422, H, f"<h1>Invalid</h1><p>{message}: {esc(v)}</p>"
    return page(f"<p>{esc(v)} accepted</p>", "Form")


def unbalanced(r):
    """Query language of a search box: quotes group words, so an odd one is an error."""
    try:
        return page(listing([t for t in ARTICLES if all(w.lower() in text_of(t) for w in shlex.split(value(r)))]), "Search")
    except ValueError as exc:
        return 400, H, f"<p>Incomplete input in your search: {esc(str(exc))}</p>"


def waf(r):
    v = unquote(r.raw_path)
    if re.search(r"(?i)union|sleep|waitfor|etc/passwd|<script|\.\./|\$\(", v):
        return 403, H, "<h1>Request blocked</h1><p>Ray " + secrets.token_hex(8) + "</p>"
    if re.search(r"\b(\w+)\s*=\s*\1\b", v):                      # tautologies only
        return 406, H, "<h1>Not Acceptable</h1>"
    return (429, {**H, "Retry-After": "0"}, "slow down") if "{{" in v else page(listing(["lamp"]), "Shop")


def waf_untrue(r):
    """Blocks comparisons of different numbers: the mirror image of a tautology rule."""
    m = re.search(r"(\d+)=(\d+)", value(r))
    return (403, H, "blocked") if m and m[1] != m[2] else substring(r)


def every(n, then):
    """``then`` for the first ``n`` requests, a block page afterwards."""
    count = itertools.count()
    return lambda r: then(r) if next(count) < n else (403, H, "<h1>Too many requests from your network</h1>")


def balancer(period=2):
    count = itertools.count()
    return lambda r: page(listing(["lamp"] if next(count) % period else ["lamp", "red chair"]),
                          "Shop v2" if next(count) % 3 else "Shop")


def ab_test(r):
    return page(f"<div class={random.choice('ab')}>{random.choice(('Buy now', 'Order today'))}</div>\n" + listing(["lamp"]))


def encodings(r):
    v = value(r)
    return page(f"<p>{esc(v)}</p>\n<a href=\"/s?q={quote(v)}\">link</a>\n<input value=\"{esc(v)}\">\n<script>var q={json.dumps(v)[:-1]}"
                .replace("</", "<\\/") + '";</script>\n' + f"<!-- {esc(v).replace('--', '')} -->\n<title>{esc(v)}</title>"
                f"<p>{esc(v).upper()}</p><p>{esc(v).lower()}</p><p>{esc(v.strip())[:20]}</p><textarea>{esc(v)}</textarea>", "Echo")


def shown(change):
    return lambda r: page(f"<p>You searched for <b>{esc(change(value(r)))}</b></p>\n" + listing(["lamp"]))


def lenient(r):
    m = re.match(r"\s*-?\d+", value(r))                       # parseInt, PHP (int), MySQL
    n = int(m[0]) if m else 0
    return page(listing([list(ARTICLES)[n % len(ARTICLES)]]) + f"<p>item {n}</p>", "Item")


def slug(r):
    m = re.match(r"(\d+)(?:-[\w-]*)?$", value(r))
    return page(f"<p>item {m[1]}</p>", "Item") if m else (404, H, "<h1>Not Found</h1>")


def jitter(r):
    time.sleep(random.choice((0, 0, .02, .1)))
    return page(listing(["lamp"]))


def huge(r):
    rows = "\n".join(f"<li>row {i} {i * 7919 % 1000}</li>" for i in range(9000))
    return page(f"<p>{esc(value(r))}</p>\n<ul>{rows}</ul>", "Archive", f"<p>{random.random()}</p>")


def sorted_list(r):
    key = {"name": str.lower, "length": len}.get(value(r), lambda t: 0)
    return page(listing(sorted(ARTICLES, key=key)), "List")


def json_echo(r):
    return 200, J, json.dumps({"query": value(r), "id": secrets.token_hex(8), "items": [{"n": "lamp"}], "ts": time.time()})


def wiki(r):
    """A page per name; paths are names too, so the article *about* a file is served for its path."""
    v = value(r)
    hit = [t for t in ARTICLES if v and v.lower() in text_of(t)] or [
        t for t in ARTICLES if words(v) and all(w in words(text_of(t)) for w in words(v))]
    return page(f"<pre>{esc(ARTICLES[hit[0]])}\n{PASSWD if 'passwd' in ARTICLES[hit[0]] else ''}</pre>", hit[0]) if hit else (
        404, H, "<h1>No such article</h1>")


def error_quote(r):
    v = value(r)
    return 400, H, f"<h1>Bad request</h1><pre>cannot parse '{esc(v)}' near \"{esc(v[-3:])}\": unexpected input</pre>"


def objects(r):
    """Parses name[op]= like PHP or qs, shows what it got and never queries with it."""
    got = {k: v for k, v in r.query.items() if k.startswith("q")}
    return page(f"<p>{esc(json.dumps(got))}</p>\n" + listing(["lamp"]) + f"<a href=\"?{esc(r.raw_path.partition('?')[2])}&page=2\">next</a>")


def support(r):
    """Knowledge base whose only article on databases quotes one error message."""
    v, title = value(r), "SQLite quotes"
    return page(listing([title] if v and v.lower() in text_of(title) else []), "Support")


def counter(r):
    v = value(r)
    return page(f"<p>{len(v)} characters, {len(v.split())} words, {len(set(words(v)))} different, {sum(map(str.isdigit, v))} digits</p>")


def markdown(r):
    v = re.sub(r"\*(.+?)\*", r"<em>\1</em>", esc(value(r), quote=False))
    return page("<p>" + re.sub(r"`(.+?)`", r"<code>\1</code>", re.sub(r"(?m)^#+\s*(.*)", r"<h2>\1</h2>", v)) + "</p>", "Preview")


def plain_text(r):
    """Removes the markup of a document and decodes its entities, as a search snippet does."""
    text = html.unescape(re.sub(r"<[^<>]*>", " ", value(r)))
    return page(f"<p>{esc(text)}</p>" + (f"<pre>{PASSWD}</pre>" if "passwd" in value(r) else ""), "Snippet")


def docs(r):
    return page("<pre>" + "\n\n".join(esc(f"{t}\n{x}") for t, x in ARTICLES.items()) + f"\n{PASSWD}</pre>", "Manual")


def odd_quotes(r):
    """Counts quotes: an odd number is a mistake of the writer. Nothing is done with them."""
    return (500, H, "<h1>Could not be saved</h1>") if value(r).count("'") % 2 else page("<p>Thank you.</p>", "Saved")


def language(r):
    """Text in a few languages; anything else, paths too, gives the first."""
    return page(f"<p>{'God dag' if value(r) == 'sv' else 'Good day'}</p>", "Hello")


def last_name(r):
    """Keeps only what stands behind the last slash, as basename() does."""
    name = value(r).replace("\\", "/").rpartition("/")[2]
    return page(f"<p>{esc(ARTICLES[name])}</p>", "Article") if name in ARTICLES else (404, H, "<h1>No such article</h1>")


def per_ten(r):
    """Price for ten: reads the leading number and ignores the rest, as intval() does."""
    m = re.match(r"\s*(\d{1,6})", value(r))
    return page(f"<p>{int(m[1]) * 10 if m else 0} EUR</p>", "Price for ten")


def tags_removed(r):
    """Removes tags until none is left, then encodes."""
    v = value(r)
    while (new := re.sub(r"<[^<>]*>", "", v)) != v:
        v = new
    return page(f"<p>{esc(v)}</p>", "Plain")


ROUTES = {
    "/odd_quotes": odd_quotes, "/language": language, "/last_name": last_name, "/per_ten": per_ten, "/tags_removed": tags_removed,
    "/substring": substring, "/all_words": all_words, "/long_words": long_words, "/any_word": any_word, "/similar": similar,
    "/calculator": calculator, "/inline_sums": inline_sums, "/by_class": by_class, "/unbalanced": unbalanced, "/waf": waf,
    "/waf_untrue": waf_untrue, "/ab_test": ab_test, "/encodings": encodings, "/upper": shown(str.upper), "/lower": shown(str.lower),
    "/trim": shown(lambda v: v.strip()[:20]), "/lenient": lenient, "/slug": slug, "/jitter": jitter, "/huge": huge,
    "/sorted": sorted_list, "/json": json_echo, "/wiki": wiki, "/error_quote": error_quote, "/objects": objects, "/docs": docs,
    "/support": support, "/counter": counter, "/markdown": markdown, "/plain_text": plain_text,
}
NAMES = {"/language": "path", "/last_name": "path", "/wiki": "path", "/plain_text": "doc"}
# Values that suit a route better than the common ones.
VALUES = {"/language": {"alice": "en", "lamp": "sv"}, "/per_ten": {"alice": "7", "lamp": "12"}, "/calculator": {"alice": "7", "lamp": "7*6"}, "/slug": {"lamp": "7-blue-chair"}, "/sorted": {"alice": "name"},
          "/plain_text": {"alice": "<note><to>alice</to><text>hello you</text></note>"}}


def scan(routes, seeds, allow=("safe", "intrusive")):
    checks = tuple(c for c in registry.load() if c.split(".")[0] in MODULES)
    lab = Lab(routes, fallback=lambda r: page("<div id=app></div>", "Single page app"))      # catch-all 200
    lab.server.RequestHandlerClass.disable_nagle_algorithm = True
    lab.server.socket.listen(128)                         # a full backlog costs the client a second
    with lab.session(allow=allow, budget=60_000) as s:
        s.client.back_off = lambda *a: None                   # no real waiting after a 429
        report = Scanner(s, ScanOptions(checks=checks, workers=16, passive=False)).run(
            [s.with_(url=lab.url(s.url)) for s in seeds])
    assert report.errors == [] and not report.stopped and report.targets == len(seeds)
    return [f"{f.check_id} {f.url} {f.evidence}" for f in report.findings]


@pytest.mark.parametrize("value", ["", "alice", "lamp"])
def test_noisy_site_is_silent(value):
    assert scan(ROUTES, [Req(f"{p}?{NAMES.get(p, 'q')}={quote(VALUES.get(p, {}).get(value, value))}") for p in ROUTES]) == []


def test_noisy_api_is_silent(value=7):
    """The same pages as JSON calls, with requests that may change data allowed."""
    assert scan(ROUTES, [Req(p, "POST", J, json.dumps({NAMES.get(p, "q"): value, "n": 1})) for p in ROUTES],
                allow=("safe", "intrusive", "state_changing")) == []


def test_pages_that_change_by_themselves():
    for _ in range(2):
        assert scan({"/two*": balancer(2), "/three*": balancer(3), "/five*": every(5, substring), "/twelve*": every(12, substring),
                     "/more*": every(25, all_words)}, [Req(f"{p}?q=alice") for p in ("/two", "/three", "/five", "/twelve", "/more")]) == []


def test_stop_always_ends_a_check():
    """Whatever request it happens at, StopScan leaves the check; nothing is sent afterwards."""
    vulnerable = {
        "/sql": lambda r: (200, H, "near \"'\": syntax error" if value(r).count("'") % 2 else str(len(value(r)))),
        "/echo": lambda r: (200, H, f"<p>{value(r)}</p>"),
        "/math": lambda r: (200, H, re.sub(r"(?:\{\{|\$\(\()(\d+)\*(\d+)(?:\}\}|\)\))", lambda m: str(int(m[1]) * int(m[2])), value(r))),
        "/file": lambda r: (200, T, PASSWD if value(r).endswith("../etc/passwd") else "no" if "rv" in value(r) else "hello"),
        "/xml": lambda r: (200, T, r.body)}
    seeds = [Req("/sql?q=7"), Req("/echo?q=alice"), Req("/math?q=alice"), Req("/file?path=a.txt"),
             Req("/xml", "POST", {"Content-Type": "application/xml"}, "<a><b>hello</b></a>")]
    checks = [c for i, c in registry.load().items() if i.split(".")[0] in MODULES and not c.info.needs_oob]
    lab = Lab(vulnerable)
    with lab.session(allow=("safe", "intrusive", "state_changing")) as s:
        for check, seed in itertools.product(checks, seeds):
            req = seed.with_(url=lab.url(seed.url))
            for budget in range(40):
                s.client.sent, s.client.max_requests = 0, budget + 5
                s._baselines.clear()
                s.baseline(req), s.baseline(req, samples=3)
                try:
                    run_check(s, check, req)
                except StopScan:
                    assert s.client.sent == s.client.max_requests
                    continue
                assert s.client.sent <= s.client.max_requests
                break
            else:
                raise AssertionError(f"{check.info.id} needs more than 40 requests")
