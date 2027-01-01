"""The guard as an adversary meets it: addresses, paths, robots.txt, limits, mode, decisions and the record."""
import json
import threading
import time
from types import SimpleNamespace
from urllib.parse import urljoin

import pytest

from raven.active.http import Req, Resp, StopScan
from raven.autopilot.guard import AUTO, MANUAL, REFUSALS, WINDOW, Audit, Guard, Robots, mask, verify_audit
from raven.autopilot.rules import Rules
from tests.autopilot.helpers import ROBOTS, guarded, rules as lab_rules, site

A = "https://a.example.com"


class Clock:
    """Seconds of a run and of the day, moved by the test."""

    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


def guard(audit=None, clock=None, now=None, include=("*.example.com",), **kw):
    return Guard(Rules(include=include, **{"reviewed": True, **kw}), audit=audit, clock=clock or Clock(), now=now or Clock(0))


def resp(status=200, body="", ok=True, **headers):
    return Resp(ok=ok, status=status, headers=headers, body=body)


# ── scope ────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("url", [
    "https://evil.com/", "https://a.example.com@evil.com/", "https://evil.com@a.example.com/", "https://u:p@a.example.com/", "https://a.example.com.evil.com/",
    "https://aexample.com/", "https://example.com/", "https://evil.com#a.example.com", "https://evil.com?.example.com/", "https://evil.com\\.example.com/",
    "https://evil.com%2f.example.com/", "https://evil.com%23.example.com/", "https://a.example.com:8443/", "https://a.example.com:22/", "https://a.example.com:0/",
    "https://a.example.com:99999/", "https://a.example.com:x/", "ftp://a.example.com/", "file:///etc/passwd", "//a.example.com/", "javascript:alert(1)", "/relative", "",
    "http://127.0.0.1/", "http://2130706433/", "http://0x7f000001/", "http://127.1/", "http://[::1]/", "http://[::ffff:127.0.0.1]/", "http://169.254.169.254/latest",
    "https://a.ex\u0430mple.com/", "https://a.example.com\u3002evil.com/", "https://a\uff0eevil.com/", "https://a..example.com/", "https://a.example.com /", "https://a.example.com/\r\nHost: x",
    "https://out.example.com/", "https://OUT.example.com./", "https://x.sub.example.com/", "https://" + "a" * 9000 + ".example.com/", None, 5])
def test_outside_the_scope(url):
    g = guard(exclude=("out.example.com", "*.sub.example.com"))
    assert g.refuses(url) and not g.scope.allows_url(url)
    assert g.judge(urls=[url])[0] == "deny"


@pytest.mark.parametrize("url", [A, A + "/", "HTTPS://A.EXAMPLE.COM/x", "https://a.example.com.:443/x", "http://a.example.com:80/", A + "/x?next=https://evil.com/", "https://\uff41.example.com/"])
def test_inside_the_scope(url):
    assert guard().refuses(url) == ""


def test_an_address_in_scope_has_one_spelling():
    g = guard(include=("127.0.0.1", "::1"))
    assert not g.refuses("http://127.0.0.1/") and not g.refuses("http://[::1]/") and not g.refuses("http://[0:0:0:0:0:0:0:1]/")
    assert all(g.refuses(u) for u in ("http://127.1/", "http://2130706433/", "http://017700000001/", "http://127.0.0.2/"))


def test_a_redirect_is_judged_like_any_address():
    g = guard(deny_paths=("/admin",))
    for location in ("//evil.com/", "https://evil.com/", "http://a.example.com:8080/", "/admin", "./admin", "\\\\evil.com", "gopher://a.example.com/"):
        assert g.refuses(urljoin(A + "/", location)), location
    assert g.refuses(urljoin(A + "/", "/next")) == ""


# ── denied paths ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("path", [
    "/admin", "/admin/", "/admin/x", "/ADMIN", "/Admin/x?y=1", "/%61dmin", "/%2561dmin", "/%252561dmin", "//admin", "///admin//x", "/./admin", "/x/../admin", "/x/..//admin",
    "/x/%2e%2e/admin", "/x/%252e%252e/admin", "/x/..%2fadmin", "/x%2f..%2fadmin", "/..;/admin", "/x/..;a=b/admin", "/admin;jsessionid=1", "/admin;/x", "/;x/admin", "/x/..%5cadmin",
    "/%5cadmin", "/admin%2fx", "/admin%3fx", "/admin%23x", "/admin%00", "/admin%00.js", "/admin%20", "/admin%09", "/admin.json", "/admin/.", "/admin/x/..", "/y/x/../../admin",
    "/admin/../public", "/%25252561dmin", "/%2525252525252561dmin", "/admin#x", "/admin?/../public"])
def test_every_spelling_of_a_denied_path(path):
    g = guard(deny_paths=("/admin",))
    assert g.refuses(A + path)


@pytest.mark.parametrize("path", ["/", "/administrator", "/x/admin", "/public?next=/admin", "/admi", "/public%2Fadminx", "/a%20b", "/100%25", "/search?q=%25252525"])
def test_other_paths_stay_open(path):
    assert guard(deny_paths=("/admin",)).refuses(A + path) == ""


def test_double_slash_read_without_merging():
    assert guard(deny_paths=("/secret/x",)).refuses(A + "/secret//../x")


@pytest.mark.parametrize("pattern, denied, open_", [
    ("/api/*/users", ["/api/v1/users", "/api/v1/users/5", "/API/a/b/users"], ["/api/v1/orders", "/api"]), ("/admin/*", ["/admin", "/admin/", "/admin/x"], ["/admins"]),
    ("/*.php", ["/x.php", "/a/b.PHP"], ["/x.html"]), ("b.example.com/x", ["https://b.example.com/x"], ["/x"]), ("*.dev.example.com/", ["https://q.dev.example.com/any"], ["/any"]),
    ("https://a.example.com/x?y=1", ["/x", "/x?z"], ["https://b.example.com/x"]), ("/my%20files", ["/my%20files/a", "/%6dy%20files"], ["/my"]),
    ("/caf\u00e9", ["/caf%C3%A9", "/caf\u00e9/x"], ["/caf"]), ("/", ["/", "/x"], [])])
def test_denied_patterns(pattern, denied, open_):
    g = guard(deny_paths=(pattern,))
    full = lambda p: p if "://" in p else A + p  # noqa: E731
    assert all(g.refuses(full(p)) for p in denied) and not any(g.refuses(full(p)) for p in open_)


# ── robots.txt ───────────────────────────────────────────────────────────────

def robots(text):
    g = guard()
    g.learn_robots(A + "/robots.txt", 200, text)
    return lambda path: not g.refuses(A + path)


@pytest.mark.parametrize("rule, closed, open_", [
    ("/private", ["/private", "/privately", "/private/x?y", "/%70rivate", "/%2570rivate", "//private", "/x/../private", "/./private", "/;a/private"], ["/", "/Private", "/x/private"]),
    ("/%70riv%61te", ["/private", "/%70rivate"], ["/public"]), ("/a%2Ab", ["/a*b", "/a%2Ab"], ["/axb"]), ("/*.pdf$", ["/a.pdf", "/x/b.pdf"], ["/a.pdf.html", "/pdf"]),
    ("/a$", ["/a"], ["/ab"]), ("/a$b", ["/a$b", "/a%24b"], ["/a"]), ("/*?token=", ["/x?token=1", "/x?a=1&b?token=2", "/x?%74oken=1"], ["/x?a=1", "/x"]), ("/x?", ["/x?a"], ["/x"]),
    ("*", ["/", "/x"], []), ("/", ["/", "/x"], []), ("private", ["/private"], ["/x"]), ("/a***b", ["/axxb"], ["/axx"]), ("", [], ["/", "/x"]),
    ("/caf\u00e9", ["/caf%C3%A9"], ["/cafe"])])
def test_robots_rules(rule, closed, open_):
    may = robots(f"User-agent: *\nDisallow: {rule}\n")
    assert not any(may(p) for p in closed) and all(may(p) for p in open_)


def test_the_longest_rule_wins_and_allow_wins_a_tie():
    may = robots("User-agent: *\nDisallow: /p\nAllow: /p/help\nDisallow: /p/help/x\nAllow: /t\nDisallow: /t\n")
    assert [may(p) for p in ("/p", "/p/help", "/p/help/x", "/t", "/p/help/../report")] == [False, True, False, True, False]


@pytest.mark.parametrize("text, closed", [
    ("User-agent: other\nDisallow: /x", False), ("User-agent: other\nUser-agent: *\nDisallow: /x", True), ("User-agent: raven\nAllow: /\n\nUser-agent: *\nDisallow: /x", False),
    ("User-agent: RAVEN/2.0\nDisallow: /x\n\nUser-agent: *\nDisallow:", True), ("User-agent: ravenous-bot\nDisallow:\n\nUser-agent: *\nDisallow: /x", True),
    ("User-agent: raven\nDisallow: /y\nUser-agent: raven-sec-cli\nDisallow: /x", True), ("User-agent: *\nDisallow: /y\n\nUser-agent: a\nDisallow: /z\n\nUser-agent: *\nDisallow: /x", True),
    ("\ufeffUser-agent: *\nDisallow: /x", True), ("\u00ef\u00bb\u00bfUser-agent: *\nDisallow: /x", True), ("Disallow: /x", True), ("user agent : *\r\nDISALLOW : /x # note", True),
    ("User-agent: *\nDissallow: /x", True), ("# <html> is not served here\nUser-agent: *\nDisallow: /x", True), ("User-agent: *\n\n\nSitemap: https://e.com/s\nDisallow: /x", True),
    ("User-agent: *\nDisallow: /x" + "y" * 3000, False), ("<html><body>Not found</body></html>", False), ("\x00\x01\x02", False)])
def test_robots_groups_and_sloppy_files(text, closed):
    assert robots(text)("/x") is not closed


def test_an_overlong_rule_gets_wider_not_lost():
    assert not robots("User-agent: *\nDisallow: /" + "y" * 3000)("/" + "y" * 2500)


@pytest.mark.parametrize("status, ok, open_", [(200, True, True), (404, True, True), (401, True, True), (403, True, True), (410, True, True), (301, True, True),
                                               (429, True, False), (500, True, False), (503, True, False), (0, False, False), (200, False, False), (0, True, False)])
def test_robots_status(status, ok, open_):
    g = guard()
    g.learn_robots(A + "/", status, "", ok)
    assert (g.refuses(A + "/x") == "") is open_
    assert g.refuses(A + "/robots.txt") == "" and g.refuses("https://b.example.com/x") == "" and g.refuses("http://a.example.com/x") == ""


@pytest.mark.parametrize("text", ["User-agent: *\nDisallow: /x\n" + "#" * 600_000, "User-agent: *\n" + "\n" * 30_000, "User-agent: *\n" + "Disallow: /a\n" * 6000])
def test_a_robots_file_too_big_to_read_closes_the_host(text):
    assert not robots(text)("/free")


def test_hostile_robots_take_bounded_time():
    begin = time.perf_counter()
    for body in ("Disallow: /" + "*a" * 900 + "b\n", "Disallow: *" + "a" * 20 + "b\n", "User-agent: " + "x" * 50 + "\n", "Crawl-delay: 1e999\n", "Allow: /" + "%25" * 300 + "\n"):
        may = robots("User-agent: *\n" + body * (400_000 // len(body) if len(body) > 100 else 4000))
        may("/" + "a" * 7000)
        may("/" + "%2525" * 1400)
    assert time.perf_counter() - begin < 8


def test_crawl_delay_slows_this_host():
    g = guard(rate=10.0)
    for text, rate in (("Crawl-delay: 2", 0.5), ("Crawl-delay: 2\nCrawl-delay: 1", 0.5), ("Crawl-delay: 0", 10), ("Crawl-delay: -5", 10), ("Crawl-delay: nan", 10), ("Crawl-delay: 1e99", 1 / 60), ("Crawl-delay: x", 10)):
        g.learn_robots(A + "/", 200, "User-agent: *\n" + text)
        assert g.rate("A.example.com.") == g.rate() == rate
        assert g.rate("b.example.com") == 10


def test_respect_robots_off_reads_nothing():
    g = guard(respect_robots=False)
    assert g.knows_robots(A + "/")
    g.learn_robots(A + "/", 200, "User-agent: *\nDisallow: /")
    assert g.refuses(A + "/x") == ""


# ── mode and limits ──────────────────────────────────────────────────────────

def test_manual_is_the_default_and_blockers_keep_it():
    g = guard(reviewed=False)
    assert g.mode == MANUAL and not g.is_auto() and g.judge()[0] == "ask"
    with pytest.raises(ValueError, match="confirm"):
        g.auto()
    assert g.mode == MANUAL and g.audit.recent[-1]["event"] == "auto refused"


def test_auto_ends_with_its_minutes():
    clock = Clock()
    g = guard(clock=clock, max_minutes=10)
    g.auto()
    clock.t += 599
    assert g.is_auto() and g.seconds_left == 1
    g.started(True)
    g.before("a.example.com")
    clock.t += 1
    with pytest.raises(StopScan, match="time limit"):
        g.before("a.example.com")
    assert g.mode == MANUAL and g.seconds_left == 0 and g.judge()[0] == "ask"


def test_auto_ends_when_the_rules_are_replaced():
    g = guard()
    g.auto()
    g.rules = Rules(include=("*.example.com",), reviewed=True)
    assert not g.is_auto() and "rules changed" in g.reason
    g.rules = Rules(include=("b.example.com",), reviewed=True)
    assert g.refuses(A + "/") and not g.scope.allows_host("a.example.com") and not g.refuses("https://b.example.com/")


@pytest.mark.parametrize("valid, why", [(lambda: "the scope changed", "the scope changed"), (lambda: 1 / 0, "could not be checked")])
def test_auto_ends_when_the_permission_is_gone_or_in_doubt(valid, why):
    g = guard()
    g.auto()
    g.started(True)
    g.valid = valid
    with pytest.raises(StopScan, match=why):
        g.before("a.example.com")
    g.valid = lambda: ""
    assert not g.is_auto()                                  # it does not come back by itself


@pytest.mark.parametrize("window, minute, open_", [("08:00-18:00", 480, True), ("08:00-18:00", 479, False), ("08:00-18:00", 1080, False), ("22:00-06:00", 1380, True),
                                                   ("22:00-06:00", 0, True), ("22:00-06:00", 360, False), ("22:00-06:00", 720, False)])
def test_the_testing_window(window, minute, open_):
    g = guard(now=Clock(minute * 60), window=window)
    g.auto()
    assert g.judge()[0] == ("allow" if open_ else "deny")
    if open_:
        g.before("a.example.com")
    else:
        with pytest.raises(StopScan, match="window"):       # in Manual as well
            g.before("a.example.com")


def test_the_window_closes_while_a_request_waits():
    now = Clock(1079 * 60)
    g = guard(now=now, window="08:00-18:00", rate=0.02)
    g.pace("a.example.com", threading.Event())

    def wait(seconds):
        now.t += 60
        return False
    with pytest.raises(StopScan, match="window"):
        g.pace("a.example.com", SimpleNamespace(wait=wait))


def test_the_budget_holds_under_concurrent_requests():
    g = guard(max_requests=100)
    g.auto()
    g.started(True)
    passed, refused = [], []

    def work():
        for _ in range(50):
            try:
                g.before("a.example.com")
                passed.append(1)
            except StopScan:
                refused.append(1)
    threads = [threading.Thread(target=work) for _ in range(8)]
    [t.start() for t in threads], [t.join() for t in threads]
    assert (len(passed), len(refused), g.requests) == (100, 300, 100)


def test_pace_covers_all_hosts_together():
    g, waits = guard(rate=2.0), []
    stop = SimpleNamespace(wait=lambda s: waits.append(round(s, 3)) and False)
    for host in ("a.example.com", "A.EXAMPLE.COM.", "a.example.com", "b.example.com"):
        g.pace(host, stop)
    assert waits == [0.5, 1.0, 1.5]
    with pytest.raises(StopScan):
        g.pace("a.example.com", SimpleNamespace(wait=lambda s: True))


def test_rate_while_another_thread_learns_robots():
    g, errors = guard(), []

    def learn():
        for i in range(400):
            g.learn_robots(f"https://h{i}.example.com/", 200, "")

    def read():
        try:
            for _ in range(2000):
                g.rate()
        except RuntimeError as exc:
            errors.append(exc)
    threads = [threading.Thread(target=f) for f in (learn, read, read)]
    [t.start() for t in threads], [t.join() for t in threads]
    assert not errors


def test_switching_to_manual_stops_the_step_auto_started_but_not_an_approved_one():
    lab = site()
    with guarded(lab, lab_rules(lab)) as (g, session):
        g.auto()
        session.client.gate, seen = g.before, []
        lab.routes["/slow"] = lambda r: (seen.append(1), (200, {}, "x"))[1]
        g.started(True)
        session.client.get(f"http://127.0.0.1:{lab.port}/slow")
        done = threading.Thread(target=g.manual)
        done.start(), done.join()
        with pytest.raises(StopScan, match="Manual"):
            session.client.get(f"http://127.0.0.1:{lab.port}/slow")
        g.started(False)                                    # the operator said yes to this one
        session.client.get(f"http://127.0.0.1:{lab.port}/slow")
        assert len(seen) == 2


def test_the_guarded_scope_holds_at_the_sender_too():
    lab = site(robots=ROBOTS)
    with guarded(lab, lab_rules(lab, deny_paths=("/denied",))) as (g, session):
        base = f"http://127.0.0.1:{lab.port}"
        g.learn_robots(base + "/", 200, ROBOTS)
        send = session.client._send
        for path in ("/denied/area", "/%64enied/area", "/private/report", "/private/help/../report", "//private/report"):
            assert send({"method": "GET", "url": base + path}).get("blocked"), path
            assert session.client.get(base + path).blocked
        assert send({"method": "GET", "url": base + "/private/help"})["status"] == 200


# ── refusing hosts ───────────────────────────────────────────────────────────

def test_a_host_that_keeps_refusing_is_paused_until_the_operator_lifts_it():
    g = guard()
    for i in range(REFUSALS):
        assert g.refuses(A + "/") == ""
        g.after(Req("https://A.example.com./x"), resp(429) if i % 2 else resp(0, ok=False))
    assert "paused" in g.refuses(A + "/") and not g.scope.allows_host("A.Example.COM.") and g.scope.allows_host("b.example.com")
    assert g.judge(urls=[A + "/"])[0] == "deny" and "a.example.com" in g.snapshot()["paused"]
    g.resume_host("A.example.com")
    assert g.refuses(A + "/") == "" and g.scope.allows_host("a.example.com")
    g.after(Req(A + "/"), resp(429))
    assert g.refuses(A + "/") == ""                         # counted afresh


def test_answers_of_the_application_do_not_pause_a_host():
    g = guard()
    for status in (200, 403, 404, 500, 401, 302) * 10:
        g.after(Req(A + "/"), resp(status))
    for i in range(WINDOW * 3):
        g.after(Req("https://b.example.com/"), resp(429 if i % 3 else 200))
    assert REFUSALS > WINDOW * 2 // 3 and g.snapshot()["paused"] == {}


# ── decisions ────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("allow", [("safe",), ("safe", "intrusive"), ("safe", "intrusive", "state_changing")])
@pytest.mark.parametrize("risk", ["safe", "intrusive", "state_changing", "unheard_of", ""])
@pytest.mark.parametrize("method", ["GET", "head", "OPTIONS", "POST", "PUT", "PATCH", "DELETE", "MKCOL", "", "GET ", None])
@pytest.mark.parametrize("closed", [(), ("sqli.time",), ("sqli",)])
def test_the_verdict_table(allow, risk, method, closed):
    for auto in (False, True):
        g = guard(allow=allow, deny_checks=closed)
        if auto:
            g.auto()
        verdict, reason = g.judge(risk=risk, method=method, urls=[A + "/x"], checks=("SQLI.time",), tags={"SQLi"})
        if closed:
            want = "deny"
        elif not auto:
            want = "ask"
        elif method in ("GET", "head", "OPTIONS") and risk in ("safe", "intrusive") and risk in allow:
            want = "allow"
        else:
            want = "hold"
        assert verdict == want and reason


def test_what_auto_leaves_to_the_operator_or_refuses():
    g = guard(deny_paths=("/x",))
    g.auto()
    for url in ("/logout", "/account/delete?id=1", "/a?action=%64elete", "/a?do=sign-out"):
        assert g.judge(urls=[A + "/ok", A + url])[0] == "hold", url
    assert g.judge(urls=[A + "/ok", A + "/x"])[0] == "deny"
    assert g.judge(urls=A + "/ok")[0] == "deny"             # a text where a list belongs


def test_the_hold_list_is_bounded_and_has_no_doubles():
    g = guard()
    for i in range(700):
        g.hold(f"t{i % 600}", "r", urls=[A + "/?token=abcdef123"])
    assert len(g.held) == 500 and len(g._held_keys) == 500 and g.snapshot()["held"] == 500
    assert "abcdef123" not in json.dumps(g.held)


# ── the record ───────────────────────────────────────────────────────────────

def record(tmp_path):
    g = guard(audit=Audit(tmp_path / "run" / "audit.jsonl"))
    g.auto()
    for i in range(5):
        g.after(Req(A + f"/p{i}?q=\u2028\u0085x"), resp())
    g.manual()
    return g, (tmp_path / "run" / "audit.jsonl").read_text(encoding="utf-8")


def test_a_whole_record_verifies(tmp_path):
    g, text = record(tmp_path)
    assert verify_audit(text) == "" == verify_audit(text, g.audit.head) and verify_audit("") == ""
    assert g.audit.count == len(text.strip("\n").split("\n")) == g.snapshot()["audit"]["lines"]
    assert (tmp_path / "run" / "audit.jsonl").stat().st_mode & 0o077 == 0
    with pytest.raises(FileExistsError):                    # a record is never continued by another run
        Audit(tmp_path / "run" / "audit.jsonl")


def test_line_separators_in_data_do_not_break_the_record(tmp_path):
    audit = Audit(tmp_path / "a.jsonl")
    audit.write("x", title="a\u2028b\u2029c\x85d\x1ce\r\nf\ud800g")
    audit.write("y")
    assert verify_audit((tmp_path / "a.jsonl").read_text(encoding="utf-8"), audit.head) == ""


def test_every_change_of_a_record_shows(tmp_path):
    g, text = record(tmp_path)
    lines, head = text.strip("\n").split("\n"), g.audit.head
    join = lambda rows: "\n".join(rows) + "\n"  # noqa: E731
    for i in range(len(lines) - 1):
        assert verify_audit(join(lines[:i] + [lines[i].replace('"t":', '"t" :', 1)] + lines[i + 1:])), i
        assert verify_audit(join(lines[:i] + lines[i + 1:]))
        assert verify_audit(join(lines[:i] + [lines[i + 1], lines[i]] + lines[i + 2:]))
        assert verify_audit(join(lines[:i + 1] + [lines[i]] + lines[i + 1:]))
    changed = join(lines[:-1] + [lines[-1].replace("auto off", "auto on!")])
    assert verify_audit(changed, head) and verify_audit(join(lines[:-1]), head) and verify_audit("", head) and verify_audit(text[:-20])
    assert verify_audit("[]\n") and verify_audit("nonsense\n")


def test_concurrent_writes_keep_the_chain(tmp_path):
    audit = Audit(tmp_path / "a.jsonl")
    threads = [threading.Thread(target=lambda: [audit.write("e", i=i) for i in range(40)]) for _ in range(6)]
    [t.start() for t in threads], [t.join() for t in threads]
    assert audit.count == 240 and verify_audit((tmp_path / "a.jsonl").read_text(), audit.head) == ""


def test_auto_does_not_run_without_its_record(tmp_path):
    path = tmp_path / "run" / "a.jsonl"
    g = guard(audit=Audit(path))
    g.auto()
    path.unlink(), path.mkdir()
    g.after(Req(A + "/"), resp())
    assert not g.is_auto() and "audit log" in g.reason and g.snapshot()["audit_error"]


@pytest.mark.parametrize("text", [
    "https://a.example.com/cb?token=S3CRETVALUE&x=1", "https://a.example.com/?a=1&%74oken=S3CRETVALUE", "https://a.example.com/?PHPSESSID=S3CRETVALUE", "/x?code=S3CRETVALUE#access_token=S3CRETVALUE",
    "/x?X-Amz-Signature=S3CRETVALUE", "https://u:S3CRETVALUE@a.example.com/", "https://a.example.com/reset-password/S3CRETVALUE123", "Authorization: Bearer S3CRETVALUE", "Cookie: a=S3CRETVALUE; b=S3CRETVALUE",
    {"Authorization": "S3CRETVALUE", "X-Session": "S3CRETVALUE"}, [{"Cookie": ["S3CRETVALUE"]}], ("/?sig=S3CRETVALUE",), {"a": {"b": ["https://h/?api_key=S3CRETVALUE"]}}])
def test_secrets_do_not_reach_the_record(text, tmp_path):
    audit = Audit(tmp_path / "a.jsonl")
    audit.write("step", value=text, reason=str(text) if isinstance(text, str) else "")
    assert "S3CRET" not in (tmp_path / "a.jsonl").read_text() and "S3CRET" not in str(audit.recent)


def test_masking_keeps_what_the_operator_needs():
    assert mask("https://a.example.com/p/12?id=5&q=chair") == "https://a.example.com/p/12?id=5&q=chair"
    assert mask({"n": 1, "ok": True, "x": None}) == {"n": 1, "ok": True, "x": None}
    deep = []
    for _ in range(5000):
        deep = [deep]
    assert mask(deep)


def test_auto_and_audit_modes_are_recorded():
    g = guard()
    g.auto()
    assert g.snapshot()["mode"] == AUTO
    g.manual("x"), g.manual("y")
    assert [r["event"] for r in g.audit.recent] == ["auto on", "auto off"]
    json.dumps(g.snapshot())


def test_robots_alone():
    assert Robots().allows("/x") and not Robots(closed=True).allows("/x")


# ── signs of a ban ───────────────────────────────────────────────────────────

WALL = {"server": "cloudflare", "cf-ray": "1"}
WALL_TEXT = "<title>Attention Required! | Cloudflare</title><p>Sorry, you have been blocked</p>"


def feed(g, *answers):
    """Each answer: ``(path, Resp)``. Returns how many were given before the host was paused."""
    for n, (path, r) in enumerate(answers):
        if g.paused("a.example.com"):
            return n
        g.after(Req(A + path), r)
    return len(answers) if g.paused("a.example.com") else 0


def wall():
    return Resp(True, 403, dict(WALL), WALL_TEXT)


def test_pages_that_had_answered_and_now_show_a_block_page_pause_at_once():
    g = guard()
    feed(g, *((f"/{i}", resp()) for i in range(12)))
    assert feed(g, *((f"/{i}", wall()) for i in range(12))) == 3
    assert "had answered before" in g.paused("a.example.com") and not g.paused("b.example.com")


def test_a_block_page_on_one_path_or_to_payloads_is_no_ban_yet():
    g = guard()
    mixed = [x for i in range(20) for x in (("/one", wall()), (f"/ok{i}", resp()), (f"/p?q={i}", wall()), (f"/ok{i}b", resp()))]
    assert feed(g, ("/one", resp()), *mixed) == 0
    assert feed(g, *((f"/p?q=x{i}", wall()) for i in range(12))) == 6                      # the old rule, as before: 9 of the last 12
    assert "9 x a block page" in g.paused("a.example.com") and "filter" not in g.paused("a.example.com")
    g = guard()
    feed(g, ("/", resp()), *((f"/p?q=x{i}", wall()) for i in range(12)))
    assert "filter that stops the tests" in g.paused("a.example.com")


def test_an_ordinary_refusal_is_no_sign():
    g = guard()
    feed(g, *((f"/{i}", resp()) for i in range(10)))
    assert feed(g, *((f"/{i}", resp(403, "<h1>Forbidden</h1>")) for i in range(40))) == 0


def test_cut_connections_in_a_row():
    cut = lambda: resp(0, ok=False)  # noqa: E731
    g, bad = guard(), Resp(error="ConnectionResetError: x")
    assert feed(g, *((f"/{i}", r) for i in range(20) for r in (bad, bad, bad, bad, resp()))) == 0 or "keeps refusing" in g.paused("a.example.com")
    g = guard()
    assert feed(g, *(("/crash", bad) for _ in range(8))) == 0                               # one address that crashes
    g = guard()
    assert feed(g, *((f"/{i}", bad) for i in range(8))) == 5 and "cut 5 connections" in g.paused("a.example.com")
    g = guard()
    assert feed(g, *((f"/{i}", cut()) for i in range(8))) == 0                              # no answer: the slower rule


def test_a_long_retry_after_on_two_paths():
    g = guard()
    wait = lambda s: Resp(True, 429, {"retry-after": s}, "")  # noqa: E731
    assert feed(g, *(("/a", wait("900")) for _ in range(4)), ("/b", wait("3")), ("/b", wait("60"))) == 0
    assert feed(g, ("/c", wait("600"))) == 1 and "wait 900 s" in g.paused("a.example.com")
    g.resume_host("a.example.com")
    assert feed(g, ("/c", wait("600"))) == 0                                                # a resumed host starts afresh
