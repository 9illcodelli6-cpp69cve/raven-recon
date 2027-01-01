import base64
import json
import random
import re
from urllib.parse import unquote

import pytest

from raven.active.checks import lfi
from raven.active.checks.lfi import AliasFolder, FileRead, Normalisation, PhpFilter, passwd_line, static_files, win_ini_line
from raven.active.http import Req
from raven.active.model import insertion_points

from .lab import Lab, run_check

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WIN = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
REPORT = "Quarterly report\nall is well\n"
UNIX = {"/etc/passwd": PASSWD, "/var/www/files/report.txt": REPORT, "/var/www/files/img/a.png": "PNG-DATA"}
WINDOWS = {"/windows/win.ini": WIN, "/inetpub/files/report.txt": REPORT}


def read(path, fs=UNIX, windows=False):
    """open() on a small virtual disk: ``..`` needs an existing directory on Unix, not on Windows."""
    if "\0" in path:
        path = path.split("\0")[0]                    # old runtimes cut at NUL
    if windows:
        path = path.replace("\\", "/")
    dirs = {"/"} | {f[:i] for f in fs for i, c in enumerate(f) if c == "/" and i}
    here = ""
    for part in path.split("/"):
        if part in ("", "."):
            continue
        here = here.rpartition("/")[0] if part == ".." else f"{here}/{part}"
        if not windows and (here or "/") not in dirs and here not in fs:
            return None
    return fs.get(here)


def page(text):
    return (200, {"Content-Type": "text/plain"}, text) if text is not None else (404, {"Content-Type": "text/plain"}, "no such file")


def scan(handler, query="file=report.txt", check=FileRead, path="/d", **kw):
    lab = Lab({path: handler})
    with lab.session() as s:
        found = run_check(s, check(), Req(lab.url(f"{path}?{query}")), **kw)
    return found, lab


JOIN = "/var/www/files/"
VULNERABLE = {
    "plain": lambda v: read(JOIN + v),
    "absolute path wins": lambda v: None if ".." in v else read(v if v.startswith("/") else JOIN + v),
    "strips ../ once": lambda v: read(JOIN + v.replace("../", "").lstrip("/")),
    "filters, then decodes again": lambda v: None if "../" in v else read(JOIN + unquote(v).lstrip("/")),
    "checks the extension": lambda v: read(JOIN + v.lstrip("/")) if v.endswith(".txt") else None,
    "windows": lambda v: read("/inetpub/files/" + v, WINDOWS, True),
    "windows, filters /": lambda v: None if "/" in v[2:] else read("/inetpub/files/" + v, WINDOWS, True),
}

VULNERABLE["windows, refuses every /"] = lambda v: None if "/" in v else read("/inetpub/files/" + v, WINDOWS, True)
VULNERABLE["windows, refuses / and .. but takes an absolute path"] = \
    lambda v: None if "/" in v or ".." in v else read(v[2:] if v[1:2] == ":" else "/inetpub/files/" + v, WINDOWS, True)


@pytest.mark.parametrize("name", VULNERABLE)
def test_read_finds(name):
    (f,), lab = scan(lambda r: page(VULNERABLE[name](r.query["file"])))
    assert f.confidence == "confirmed" and f.severity == "high" and f.param == "file"
    assert ("[fonts]" if "windows" in name else "root:x:0:0:root:/root:/bin/bash") in f.evidence
    assert "daemon" not in json.dumps(f.to_dict()) and "daemon" not in f.response.body
    assert len(lab.hits) <= 2 + 16


def test_read_expected_folder_prefix_and_json_body():
    def start(r):
        v = r.query["image"]
        return page(read(v) if v.startswith("/var/www/files/img/") else None)
    (f,), lab = scan(start, "image=/var/www/files/img/a.png")
    assert f.confidence == "confirmed" and len(lab.hits) <= 15

    lab = Lab({"/j": lambda r: (200, {"Content-Type": "application/json"},
                                json.dumps({"data": read(JOIN + r.json["reportFile"])}).replace("/", "\\/"))})
    req = Req(lab.url("/j"), "POST", {"Content-Type": "application/json"}, '{"reportFile":"report.txt","n":1}')
    with lab.session() as s:
        (f,) = run_check(s, FileRead(), req)
    assert f.param == "reportFile" and f.point == "json"


def test_read_when_the_original_file_is_missing():
    (f,), lab = scan(lambda r: page(read(JOIN + r.query.get("file", ""))), "file=gone.txt")
    assert f.confidence == "confirmed" and len(lab.hits) <= 8


def test_read_reflection_does_not_hide_the_path():
    (f,), _ = scan(lambda r: page(f"File {r.query['file']}:\n" + (read(JOIN + r.query["file"]) or "missing")))
    assert f.confidence == "confirmed"


def fixed(v):
    name = v.replace("\\", "/").rpartition("/")[2]
    return read(JOIN + name)


def normalises(v):
    """Resolves the path lexically and refuses to leave the folder: path semantics, not vulnerable."""
    out = []
    for part in v.split("/"):
        if part == "..":
            if not out:
                return None
            out.pop()
        elif part not in ("", "."):
            out.append(part)
    return read(JOIN + "/".join(out))


ARTICLE = "How to read /etc/passwd:\n" + PASSWD + WIN
SAFE = {
    "basename": lambda r: page(fixed(r.query["file"])),
    "normalises and checks": lambda r: page(normalises(r.query["file"])),
    "allow list": lambda r: page({"report.txt": REPORT}.get(r.query["file"])),
    "reflects": lambda r: f"<p>{r.query['file']}</p>",
    "random": lambda r: f"<p>{random.random()}</p>\n<i>{random.random()}</i>",
    "always 500": lambda r: (500, {}, "failed opening " + r.query["file"]),
    "always the same": lambda r: "<p>ok</p>",
    "marker in the baseline": lambda r: ARTICLE,
    "search that finds an article": lambda r: page(
        ARTICLE if re.search("passwd|win.ini", r.query["file"]) else normalises(r.query["file"])),
}


@pytest.mark.parametrize("name", SAFE)
def test_read_is_quiet(name):
    found, lab = scan(SAFE[name])
    assert found == [] and len(lab.hits) <= 2 + 12


def test_read_costs_nothing_on_other_inputs():
    found, lab = scan(lambda r: page("x"), "profile=anna&id=7&file=12&page=3&url=http://a.test/x.pdf&doc=true&q=hello")
    assert found == [] and len(lab.hits) == 2         # the baseline
    found, lab = scan(lambda r: "<p>same</p>", "lang=en")
    assert found == [] and len(lab.hits) == 3


def test_read_unrepeatable_hit_is_not_reported():
    seen = []

    def once(r):
        v = r.query["file"]
        if "etc/passwd" in v and "rv" not in v:
            seen.append(v)
            return page(PASSWD if len(seen) == 1 else None)
        return page(normalises(v))
    assert scan(once)[0] == [] and len(seen) == 2


@pytest.mark.parametrize("match", [
    lambda v: v.strip("./") and v in "read /etc/passwd or ../../../../../../../../etc/passwd",       # substring
    lambda v: re.findall(r"\w+", v) and set(re.findall(r"\w+", v)) <= {"read", "etc", "passwd"}])      # words
def test_read_article_about_the_file(match):
    found, lab = scan(lambda r: page(ARTICLE if match(r.query["file"]) else "no such article"), "file=")
    assert found == [] and len(lab.hits) <= 2 + 8


@pytest.mark.parametrize("method,path,body", [
    ("GET", "/file/delete", ""), ("GET", "/d", "action=remove"), ("DELETE", "/d", ""), ("PUT", "/d", ""),
    ("POST", "/upload", ""), ("POST", "/editor", "content=hello"), ("POST", "/fs", "op=rename")])
def test_requests_that_write_the_named_file_are_left_alone(method, path, body):
    lab = Lab({path: lambda r: page(read(JOIN + r.query["file"]))})
    extra = {"headers": {"Content-Type": "application/x-www-form-urlencoded"}, "body": body} if method == "POST" else {}
    url = f"{path}?file=report.php" + ("&" + body if body and method == "GET" else "")
    with lab.session(allow=("safe", "state_changing"), headers={"Cookie": "PHPSESSID=1"}) as s:
        for check in (FileRead, PhpFilter):
            assert run_check(s, check(), Req(lab.url(url), method, **extra), name="file") == []
    assert len(lab.hits) == 2                         # the baseline


def test_markers():
    assert passwd_line("<pre>root:*:0:0:System Administrator:/var/root:/bin/sh</pre>").endswith("/bin/sh")
    assert not passwd_line("the root:x:0:0: entry") and not passwd_line("chroot:x:0:0:a:/b:/bin/c")
    assert win_ini_line(WIN) == "[fonts]" and not win_ini_line("load [fonts] and [fonts]")


# ── php://filter ─────────────────────────────────────────────────────────────

SOURCE = "<?php\n$db_password='hunter2hunter2';\necho 'home';"


def php(r, *, wrappers=True, suffix="", php_header=True):
    v = r.query.get("page", "") + suffix
    m = re.fullmatch(r"php://filter//?convert\.base64-encode/resource=(.*)", v)
    files = {"home.php": SOURCE, "index.php": SOURCE}
    if m and wrappers:
        out = base64.b64encode(files[m[1]].encode()).decode() if m[1] in files else "Warning: failed to open stream"
    else:
        out = "home" if v in files else "Warning: failed to open stream"
    return 200, {"Content-Type": "text/html", **({"X-Powered-By": "PHP/8.1"} if php_header else {})}, f"<body>{out}</body>"


@pytest.mark.parametrize("query,suffix", [("page=home.php", ""), ("page=home", ".php"), ("page=missing", "")])
def test_php_filter_finds_without_keeping_source(query, suffix):
    (f,), lab = scan(lambda r: php(r, suffix=suffix), query, PhpFilter, "/index.php")
    assert f.confidence == "confirmed" and len(lab.hits) <= 2 + 5
    text = json.dumps(f.to_dict()) + f.response.body
    assert "hunter2" not in text and "PD9waHA" not in text


@pytest.mark.parametrize("handler", [
    lambda r: php(r, wrappers=False), lambda r: (200, {}, r.query["page"]),
    lambda r: (200, {}, "data:;base64," + base64.b64encode(SOURCE.encode()).decode()),
    lambda r: (200, {}, base64.b64encode(SOURCE.encode()).decode() if "filter" in r.query["page"] else "x")])
def test_php_filter_is_quiet(handler):
    found, lab = scan(handler, "page=home.php", PhpFilter, "/index.php")
    assert found == [] and len(lab.hits) <= 7


def test_php_filter_only_on_php():
    found, lab = scan(lambda r: php(r, php_header=False), "page=home", PhpFilter, "/view")
    assert found == [] and len(lab.hits) == 2


# ── normalisation ────────────────────────────────────────────────────────────

CSS = "body { color: #123456; margin: 0 }\n"
SITE = {"/srv/app/static/css/app.css": CSS, "/srv/app/img/logo.png": "P" * 64, "/etc/passwd": PASSWD}
HOME = '<link href="/static/css/app.css?v=3" rel=stylesheet><img src="img/logo.png"><script src="//cdn.test/static/x.js"></script>'


def web(location="/static/", alias="/srv/app/static/", tomcat=False, raw_root=False, server="nginx"):
    def serve(r):
        p = r.raw_path.split("?")[0]
        if p == "/":
            return 200, {"Content-Type": "text/html"}, HOME
        h = {"Server": server, "Content-Type": "text/css"}
        if raw_root and p.startswith("/static/"):
            out = read("/srv/app" + unquote(p), SITE)
        else:
            if tomcat:
                p = "/".join(s.split(";")[0] for s in p.split("/"))
            parts = []
            if p.startswith(location) and ".." in p.split("/")[1]:
                out = read(alias + p[len(location):], SITE)
                return (200, h, out) if out else (404, h, "nope")
            for s in unquote(p).split("/"):
                if s == ".." and parts:
                    parts.pop()
                elif s not in ("", ".", ".."):
                    parts.append(s)
            p = "/" + "/".join(parts)
            out = read(alias + p[len(location):], SITE) if p.startswith(location) else None
        return (200, h, out) if out else (404, h, "nope")
    lab = Lab({}, fallback=serve)
    with lab.session() as s:
        return run_check(s, Normalisation(), Req(lab.url("/"))), lab


def test_normalisation_alias_off_by_slash():
    (f,), lab = web(location="/static")
    assert f.confidence == "confirmed" and f.severity == "high" and "/static../static/css/app.css" in f.evidence
    assert len(lab.hits) <= 8


def test_normalisation_path_parameter_behind_proxy():
    (f,), lab = web(tomcat=True)
    assert f.severity == "low" and "..;" in f.evidence and f.confidence == "confirmed"
    assert web(tomcat=True, server="Apache-Coyote/1.1")[0] == []      # no proxy, nothing to bypass


def test_normalisation_web_server_traversal():
    (f,), lab = web(raw_root=True)
    assert "document root" in f.title and "root:x:0:0" in f.evidence and len(lab.hits) <= 18


def test_normalisation_quiet_on_fixed_and_catch_all_servers():
    found, lab = web()
    assert found == [] and len(lab.hits) <= 18
    for handler in (lambda r: HOME + CSS, lambda r: HOME if r.path == "/" else CSS,
                    lambda r: HOME if r.path == "/" else CSS + str(random.random()),
                    lambda r: HOME if r.path == "/" else (500, {}, r.raw_path),
                    lambda r: HOME if r.path == "/" else CSS if r.path.endswith("/css/app.css") else (404, {}, "")):
        lab = Lab({}, fallback=handler)
        with lab.session() as s:
            assert run_check(s, Normalisation(), Req(lab.url("/"))) == []
        assert len(lab.hits) <= 18


def test_static_files_same_origin_only():
    assert static_files("http://in.test/", HOME) == {"static": "/static/css/app.css", "img": "/img/logo.png"}


def test_path_segment_with_file_name():
    lab = Lab({}, fallback=lambda r: page(read(JOIN + r.path[len("/dl/"):])))
    req = Req(lab.url("/dl/report.txt"))
    assert [p.kind for p in insertion_points(req)] == ["path"]
    with lab.session() as s:
        (f,) = run_check(s, FileRead(), req)
    assert f.point == "path" and "..%2F" in f.request.url


def test_windows_value_with_a_folder_and_its_fixed_twin():
    def vulnerable(r):
        v = r.query["file"]
        return page(read("/inetpub/" + v, WINDOWS, True) if v.startswith("files\\") and "/" not in v else None)

    def fixed(r):
        v = r.query["file"]
        return page(read("/inetpub/" + v, WINDOWS, True) if re.fullmatch(r"files\\(?:\.\\)?[\w.]+", v) else None)
    (f,), lab = scan(vulnerable, "file=files%5Creport.txt")
    assert f.confidence == "confirmed" and "win.ini" in f.evidence and len(lab.hits) <= 2 + 16
    found, lab = scan(fixed, "file=files%5Creport.txt")
    assert found == [] and len(lab.hits) <= 2 + 16


# ── alias in deeper folders ──────────────────────────────────────────────────

LOGO = "<svg>" + "x" * 60 + "</svg>"


def media_site(location, alias="/srv/up/media/"):
    """A page under /app/ with its images in /app/media/; only the page knows that folder."""
    files = {"/srv/up/media/logo.svg": LOGO, "/srv/up/media/icons/a.svg": LOGO + "a", "/srv/up/app.py": "SECRET"}

    def serve(r):
        p = r.raw_path.split("?")[0]
        if p in ("/", "/app/page"):
            return 200, {"Content-Type": "text/html"}, "<h1>x</h1>" + ("<img src=media/icons/a.svg><img src=media/logo.svg>" if p != "/" else "")
        out = read(alias + p[len(location):], files) if p.startswith(location) and "/../" not in p else None
        return (200, {"Content-Type": "image/svg+xml"}, out) if out else (404, {}, "")
    return Lab({}, fallback=serve)


@pytest.mark.parametrize("location,hit", [("/app/media", True), ("/app/media/", False)])
@pytest.mark.parametrize("start", ["/app/page", "/app/media/logo.svg"])
def test_alias_folder(location, hit, start):
    lab = media_site(location)
    with lab.session() as s:
        assert run_check(s, Normalisation(), Req(lab.url(start))) == []           # the home page shows nothing
        found = run_check(s, AliasFolder(), Req(lab.url(start)))
        first = len(lab.hits)
        assert run_check(s, AliasFolder(), Req(lab.url(start))) == [] and len(lab.hits) == first      # once per folder
    assert [f.confidence for f in found] == (["confirmed"] if hit else [])
    if hit:
        assert found[0].url.endswith("/app/media/") and "/app/media../media/" in found[0].evidence
        assert "SECRET" not in str(found[0].to_dict()) and not any("app.py" in h.raw_path for h in lab.hits)


def test_alias_folder_is_capped_and_ignores_catch_all_servers():
    links = "".join(f"<img src=/d{i}/e/f.svg>" for i in range(30))
    lab = Lab({}, fallback=lambda r: (200, {"Content-Type": "text/html"}, links if r.path == "/p" else LOGO))
    with lab.session() as s:
        assert run_check(s, AliasFolder(), Req(lab.url("/p"))) == []
    assert len(lab.hits) <= 2 + 10 * 4


# ── the application adds an ending of its own ────────────────────────────────

TEXTS = {"/srv/app/lang/en.json": "Hello", "/srv/app/lang/sv.json": "Hej", "/etc/passwd": PASSWD}


def translations(check=lambda v: v, fallback=False):
    import posixpath

    def route(r):
        v = check(r.query["lang"])
        text = TEXTS.get(posixpath.normpath(f"/srv/app/lang/{v}.json")) if v is not None and "\0" not in v else None
        return page(text or (TEXTS["/srv/app/lang/en.json"] if fallback else None))
    return route


def test_read_finds_a_climb_behind_a_fixed_ending():
    (f,), lab = scan(translations(), "lang=en", path="/strings")
    assert (f.severity, f.confidence, f.request.url) == ("medium", "confirmed", lab.url("/strings?lang=..%2Flang%2Fen"))
    assert f.detail["not_tested"] and len(lab.hits) <= 2 + 16 + 4


@pytest.mark.parametrize("route", [
    translations(lambda v: v if v in ("en", "sv") else None), translations(lambda v: v if v in ("en", "sv") else "en", True),
    translations(lambda v: v if ".." not in v else None), translations(lambda v: v.replace("../", "")), translations(lambda v: v.rpartition("/")[2]),
    translations(lambda v: re.sub(r"\W", "", v)), lambda r: page("Hello")],
    ids=["allow-list", "allow-list with a default", "no dots", "dots removed", "last part only", "letters only", "ignored"])
def test_read_sees_no_climb(route):
    found, lab = scan(route, "lang=en", path="/strings")
    assert found == [] and len(lab.hits) <= 2 + 16 + lfi.MAX_NAMES + 3
