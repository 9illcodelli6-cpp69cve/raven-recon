"""Exact replay of a recorded exchange: one judge, used live by ``verify`` and inside stand-alone scripts.

``python_script`` and ``curl_script`` turn the exchange of a finding (``raven.active.evidence``) into a file a
triager can run without RAVEN. Each contacts only the recorded origin, takes sessions from environment
variables, sends a baseline, a control and the proof, and ends with one of three answers:

* ``reproduced`` (exit 0): what sets the recorded answer apart came back, and no comparison request shows it,
* ``not reproduced`` (1): it did not come back although the endpoint and the sessions work as they did,
* ``cannot tell`` (2): anything else. A login page, 401, 403, 407, 429 or a server error is always this.

It repeats recorded requests, so it proves that the same answer comes again, not that the class of flaw is
still there or gone. Re-running the check (``proof.verify``) is the stronger test where a check exists.

Nothing of a finding is ever put into code: the data is a list of Python string literals (``repr`` of ASCII
JSON) or quoted shell words.
"""
from __future__ import annotations

import json
import re
import shlex

from .http import _shell

RECORD = ("status", "type", "location", "login", "wall", "cached", "outline")     # what the judge needs of a recorded answer

# Kept as text because the same lines go into the scripts, and a packed build has no source files to read.
JUDGE = r'''
VOLATILE = re.compile(
    r"\b[0-9a-f]{16,}\b|\b[0-9a-f]{8}-[0-9a-f-]{27}\b|\b\d{10,13}\b|"
    r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d)?(?:\.\d+)?Z?|\b\d\d:\d\d:\d\d\b", re.I)
REFUSED = (401, 403, 406, 407, 421, 425, 429, 451)
LOGIN_URL = re.compile(r"(?:log|sign)[-_]?(?:in|on)\b|/(?:sso|saml|auth|cas)(?:[/?]|$)", re.I)
PASSWORD = re.compile(r"<input[^>]{1,300}type\s{0,3}=\s{0,3}[\"']?password", re.I)
WALL = re.compile(r"captcha|just a moment|attention required|access denied|unusual traffic|"
                  r"request (?:was |has been )?(?:blocked|rejected)|web application firewall", re.I)


def pieces(text):
    """The page as short pieces, with times and long ids blanked."""
    text = VOLATILE.sub("#", text[:200000])
    found = (p.strip() for p in re.split(r"[\r\n]+|(?<=>)(?=<)|(?<=[,{}\[])\s*(?=[\"{])", text))
    return [p for p in found if len(p) > 3 and re.search(r"\w", p)]


def mark(piece):
    return hashlib.sha256(piece.encode("utf-8", "replace")).hexdigest()[:12]


def outline(text):
    return {mark(re.sub(r"\d+", "#", p)) for p in pieces(text)}


def header(answer, name):
    return next((v for k, v in answer["headers"] if k.lower() == name), "")


def kind(answer):
    return header(answer, "content-type").split(";")[0].strip().lower()


def place(answer):
    """Where a redirect leads: host and path, without numbers and long ids."""
    u = urlsplit(header(answer, "location")[:4000].replace("[", "").replace("]", ""))
    return re.sub(r"\d+", "#", VOLATILE.sub("#", u.netloc + u.path))


def login(answer):
    if 300 <= answer["status"] < 400:
        return bool(LOGIN_URL.search(header(answer, "location")[:2000]))
    return bool(PASSWORD.search(answer["body"][:200000]))


def refusal(answer, was):
    """Why this answer says nothing about the finding. ``was``: the recorded answer to the same request, or None."""
    status, before = answer["status"], (was or {}).get("status")
    if not status:
        return "no answer (%s)" % (answer.get("error") or "unknown error")
    if login(answer) and not (was and was.get("login")):
        return "a login page: is the session still valid?"
    if status != before and status in REFUSED:
        return "status %d: a refusal, a dead session or a rate limit looks the same from here" % status
    if status != before and status >= 500 and was:
        return "status %d (server error or overload)" % status
    if was and not was.get("wall") and WALL.search(answer["body"][:5000]):
        return "a page that looks like a filter's"
    return ""


def changed(answer, was):
    """Why this is not the recorded answer to a comparison request."""
    why = refusal(answer, was)
    if why or not was:
        return why
    if answer["status"] != was["status"]:
        return "status %d, it was %d" % (answer["status"], was["status"])
    if kind(answer) != was["type"]:
        return "type %s, it was %s" % (kind(answer) or "none", was["type"] or "none")
    if (mark(place(answer)) if header(answer, "location") else "") != was["location"]:
        return "a redirect to another place than recorded"
    if was["outline"] and len(outline(answer["body"]).intersection(was["outline"])) < 0.3 * len(was["outline"]):
        return "a different page than the recorded one"
    return ""


def shows(signs, answer):
    """"yes", "partly" or "no": does the answer hold what set the recorded proof apart?"""
    page = {mark(p) for p in pieces(answer["body"])} if signs["marks"] else ()
    have = marks = sum(m in page for m in signs["marks"])
    for name, value in signs["headers"]:
        have += value in [VOLATILE.sub("#", v.strip()) for k, v in answer["headers"] if k.lower() == name]
    if answer["status"] != signs["status"]:
        return "partly" if have else "no"
    if have - marks == len(signs["headers"]) and 2 * marks >= len(signs["marks"]):
        return "yes"
    return "partly" if have else "no"


def decide(data, send, rounds=2):
    """(answer, reason, rows). ``send(step)`` returns {"status", "headers", "body", "error"}."""
    signs, rows, seen = data["signs"], [], []
    tests = [s for s in data["compare"] if s["role"] != "reference"]
    alive = next((s for s in tests if s["response"]), None)
    if data["no_replay"] or not alive:
        return "cannot tell", data["no_replay"] or "no comparison request was recorded", rows

    def ask(step, role):
        answer = send(step)
        rows.append({"request": role, "as": step["who"], "status": answer["status"], "bytes": len(answer["body"])})
        return answer

    for _ in range(rounds):
        for step in tests:
            answer = ask(step, step["role"])
            why = changed(answer, step["response"])
            if why:
                return "cannot tell", "the %s request got %s" % (step["role"], why), rows
            if shows(signs, answer) == "yes":
                return "cannot tell", "the %s request gets the same answer, so it proves nothing" % step["role"], rows
        proof = ask(data, "proof")
        found = shows(signs, proof)
        if found != "yes":
            why = refusal(proof, data["response"])
            if why:
                return "cannot tell", "the proof request got " + why, rows
            if found == "partly":
                return "cannot tell", "only part of the recorded proof came back: compare the answers by hand", rows
            if signs["loose"]:
                return "cannot tell", "what was recorded may change by itself, so its absence proves nothing", rows
        elif header(proof, "age") not in ("", "0") and not data["response"]["cached"]:
            return "cannot tell", "the answer came from a cache, not from the application", rows
        seen.append(found == "yes")
        if not seen[-1]:
            for step in [alive] + [s for s in data["compare"] if s["role"] == "reference"]:
                answer = ask(step, step["role"] + ", again")
                why = changed(answer, step["response"])
                if not why and step["role"] == "reference" and shows(signs, answer) != "yes":
                    why = "no longer the recorded data"
                if why:
                    return "cannot tell", "the %s request got %s" % (step["role"], why), rows
    if len(set(seen)) > 1:
        return "cannot tell", "it came back in %d of %d rounds only" % (sum(seen), len(seen)), rows
    if seen[0]:
        return "reproduced", "the recorded proof came back in %d of %d rounds" % (len(seen), len(seen)), rows
    return "not reproduced", "the recorded proof did not come back in %d rounds, the comparison requests did" % len(seen), rows
'''


class judge:
    """The functions of ``JUDGE``."""


_names: dict = {"re": re}
exec(compile("import hashlib\nfrom urllib.parse import urlsplit\n" + JUDGE, "<raven.active.repro judge>", "exec"), _names)   # our own constant text
for _name in ("pieces", "mark", "outline", "login", "place", "kind", "refusal", "changed", "shows", "decide", "VOLATILE", "REFUSED", "WALL"):
    setattr(judge, _name, staticmethod(_names[_name]) if callable(_names[_name]) else _names[_name])


# ── Python script ────────────────────────────────────────────────────────────

_HEAD = '''#!/usr/bin/env python3
"""Repeats the recorded requests of one finding against the host they were recorded on, and nothing else.

    python3 THIS_FILE --show          print the requests, send nothing
    python3 THIS_FILE                 run: baseline, control, proof, two rounds, one request per second

Sessions are read from environment variables, one header per line ("Name: value"). Without them the script says
which ones it needs. Exit code: 0 reproduced, 1 not reproduced, 2 cannot tell. Needs Python 3.8 or newer only.
Run it only against a system you are allowed to test.
"""
import argparse
import hashlib
import http.client
import json
import os
import re
import ssl
import sys
import time
from urllib.parse import urlsplit

'''

_MAIN = r'''

class Stop(Exception):
    pass


def plain(text):
    return "".join(c if c.isprintable() else "?" for c in str(text))


def session(who):
    """Headers of one account from its environment variable."""
    account = DATA["accounts"].get(who)
    if not account:
        return []
    text = os.environ.get(account["env"], "").strip()
    if not text:
        raise Stop("set %s to the session of %s (%s)" % (account["env"], account["what"], ", ".join(account["needs"])))
    if len(account["needs"]) == 1 and not re.match(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+:\s", text):
        text = account["needs"][0] + ": " + text
    found = {}
    for line in text.splitlines():
        name, sep, value = line.partition(":")
        if not sep or name.strip().lower() in ("host", "content-length", "transfer-encoding", "connection"):
            raise Stop("%s must hold lines like 'Cookie: name=value'" % account["env"])
        found[name.strip()] = value.strip()
    missing = [n for n in account["needs"] if n.lower() not in [k.lower() for k in found]]
    if missing:
        raise Stop("%s lacks %s" % (account["env"], ", ".join(missing)))
    return list(found.items())


def sender(insecure):
    context = ssl.create_default_context()
    if insecure:
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    sent = []

    def send(step):
        request = step["request"]
        u = urlsplit(request["url"])
        if "%s://%s" % (u.scheme, u.netloc) != DATA["origin"]:
            raise Stop("a request names another host than the recorded one")
        own = session(step["who"])
        names = [k.lower() for k, _ in own]
        headers = dict([(k, v) for k, v in request["headers"] if k.lower() not in names] + own)
        if not any(k.lower() == "user-agent" for k in headers):
            headers["User-Agent"] = "finding-reproduction/1.0"
        headers["Connection"] = "close"
        if sent:
            time.sleep(1)
        sent.append(1)
        make = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
        extra = {"context": context} if u.scheme == "https" else {}
        link = make(u.hostname, u.port, timeout=30, **extra)
        try:
            link.request(request["method"], (u.path or "/") + ("?" + u.query if u.query else ""),
                         body=request["body"].encode("utf-8") or None, headers=headers)
            got = link.getresponse()
            return {"status": got.status, "headers": [list(h) for h in got.getheaders()],
                    "body": got.read(5000000).decode("utf-8", "replace"), "error": ""}
        except (OSError, http.client.HTTPException, ValueError) as exc:
            return {"status": 0, "headers": [], "body": "", "error": plain("%s: %s" % (type(exc).__name__, exc))[:200]}
        finally:
            link.close()
    return send


def main():
    options = argparse.ArgumentParser(description="Repeat one recorded finding on " + plain(DATA["origin"]).replace("%", "%%"))
    options.add_argument("--show", action="store_true", help="print the requests and send nothing")
    options.add_argument("--allow-writes", action="store_true", help="also send a request that may change data")
    options.add_argument("--insecure", action="store_true", help="accept an invalid TLS certificate (your own lab)")
    args = options.parse_args()
    print(plain(DATA["title"]))
    steps = [(s["role"], s) for s in DATA["compare"]] + [("proof", DATA)]
    if args.show:
        for role, step in steps:
            r = step["request"]
            print("\n%s, sent as %s\n  %s %s" % (role, plain(step["who"]), plain(r["method"]), plain(r["url"])))
            for name, value in r["headers"]:
                print("  %s: %s" % (plain(name), plain(value)))
            if r["body"]:
                print("  " + plain(r["body"]))
        return 2
    try:
        if DATA["writes"] and not args.allow_writes:
            raise Stop("the request may change data: read it with --show, then add --allow-writes")
        for who in {s["who"] for role, s in steps if role != "reference"}:
            session(who)
        answer, why, rows = decide(DATA, sender(args.insecure))
    except Stop as exc:
        answer, why, rows = "cannot tell", str(exc), []
    for row in rows:
        print("  %-18s as %-12s status %s, %s characters" % (row["request"], plain(row["as"]), row["status"] or "-", row["bytes"]))
    print("%s: %s" % (answer, plain(why)))
    return {"reproduced": 0, "not reproduced": 1}.get(answer, 2)


if __name__ == "__main__":
    try:
        code = main()
    except (Exception, KeyboardInterrupt) as exc:
        print("cannot tell: %s" % type(exc).__name__)
        code = 2
    sys.exit(code)
'''


def environment(accounts: dict) -> dict:
    """label -> {"env": variable name, "needs": header names, "what": words for it}"""
    out, used = {}, set()
    for label, needs in accounts.items():
        name = "RAVEN_SESSION" + ("" if label == "session" else "_" + (re.sub(r"[^A-Z0-9]+", "_", label.upper()).strip("_")[:40] or "B"))
        while name in used:
            name += "_2"
        used.add(name)
        out[label] = {"env": name, "needs": list(needs), "what": "your test account" if label == "session" else f"account {label!r}"}
    return out


def _usable(exchange: dict) -> None:
    from .evidence import check_exchange
    check_exchange(exchange)
    if exchange["no_replay"]:
        raise ValueError(exchange["no_replay"])


def _data(exchange: dict, title: str) -> dict:
    """The part a script needs: no recorded page text, only its marks."""
    def answer(r):
        return r and {k: r[k] for k in RECORD}
    return {"title": title[:300], "recorded": exchange["at"], "origin": exchange["origin"], "writes": exchange["writes"],
            "no_replay": "", "accounts": environment(exchange["accounts"]), "signs": exchange["signs"],
            "who": exchange["who"], "request": exchange["request"], "response": answer(exchange["response"]),
            "compare": [{**s, "response": answer(s["response"])} for s in exchange["compare"]]}


def python_script(exchange: dict, title: str = "") -> str:
    """Raises ``ValueError`` with the reason when the finding cannot be replayed from its record."""
    _usable(exchange)
    rows = json.dumps(_data(exchange, title), indent=1, ensure_ascii=True).splitlines()
    literal = "\n".join("    " + repr(row) for row in rows)
    return f"{_HEAD}# What was recorded. Session values were removed before it was stored.\nDATA = json.loads(\n{literal}\n)\n{JUDGE}{_MAIN}"


# ── curl script ──────────────────────────────────────────────────────────────

_CURL = r'''set -u
umask 077
work=$(mktemp -d) || exit 2
trap 'rm -rf "$work"' EXIT
tell() { printf '%s: %s\n' "$1" "$2"; case $1 in reproduced) exit 0;; 'not reproduced') exit 1;; *) exit 2;; esac; }
need() { [ -n "${!1:-}" ] || tell 'cannot tell' "set $1 to the session headers, one 'Name: value' per line ($2)"; }
# ask NAME SESSION_VARIABLE HEADER_NAME RECORDED_STATUS curl-arguments...: status of the answer, or stop.
ask() {
  local name=$1 session=$2 header=$3 was=$4 status text; shift 4
  text=${session:+${!session}}
  if [ -n "$header" ] && ! [[ $text =~ ^[A-Za-z0-9_-]+:[[:space:]] ]]; then text="$header: $text"; fi
  printf '%s\n' "$text" > "$work/session"
  [ -z "${asked:-}" ] || sleep 1
  asked=1
  status=$(curl -q -s --http1.1 --globoff --path-as-is --proto '=http,https' --max-redirs 0 --max-time 30 \
    -H "@$work/session" -D "$work/$name.head" -o "$work/$name.body" -w '%{http_code}' "$@") || status=000
  touch "$work/$name.head" "$work/$name.body"
  printf '  %-10s status %s, %s bytes\n' "$name" "$status" "$(wc -c < "$work/$name.body" | tr -d ' ')"
  [ "$status" != 000 ] || tell 'cannot tell' "no answer to the $name request"
  if [ "$status" != "$was" ]; then
    case $status in 401|403|406|407|421|425|429|451|5??) tell 'cannot tell' "the $name request got status $status";; esac
    [ "$name" = proof ] || [ "$was" = any ] || tell 'cannot tell' "the $name request got status $status, it was $was"
  fi
  if grep -qiE '<input[^>]*type *= *["'\'']?password' "$work/$name.body" ||
     { case $status in 3??) true;; *) false;; esac && grep -qiE '^location:.*((log|sign)[-_]?(in|on)|/(sso|saml|auth|cas)([/?]|[[:space:]]*$))' "$work/$name.head"; }; then
    [ "$login" = yes ] || tell 'cannot tell' "the $name request got a login page"
  fi
  if [ "$wall" = no ] && head -c 5000 "$work/$name.body" | grep -qiE 'captcha|just a moment|attention required|access denied|unusual traffic|request (was |has been )?(blocked|rejected)|web application firewall'; then
    tell 'cannot tell' "the $name request got a page that looks like a filter's"
  fi
  last=$status
}
# shown NAME: does the answer hold every recorded sign?
shown() {
  [ "$last" = "$proof_status" ] || return 1
  local sign
  for sign in "${in_body[@]}"; do [ -z "$sign" ] || grep -qF -e "$sign" "$work/$1.body" || return 1; done
  for sign in "${in_head[@]}"; do [ -z "$sign" ] || tr -d '\r' < "$work/$1.head" | grep -qixF -e "$sign" || return 1; done
}
'''


def curl_script(exchange: dict, title: str = "") -> str:
    """The same three requests with curl and grep, for a reader who does not want to run Python. Its judge is
    simpler, so what the Python script can decide may be ``cannot tell`` here."""
    _usable(exchange)
    data, signs = _data(exchange, title), exchange["signs"]
    steps = [(s["role"], s) for s in data["compare"] if s["role"] != "reference"] + [("proof", data)]
    if any("\0" in s["request"]["body"] for _, s in steps):
        raise ValueError("a shell cannot hold a request body with a NUL byte")
    title = re.sub(r"[^ -~]", "?", title)[:200]
    out = ["#!/usr/bin/env bash", "# Repeats the recorded requests of one finding with curl. Exit code: 0 reproduced, 1 not reproduced,",
           "# 2 cannot tell. Run it only against a system you are allowed to test.", f"# Finding: {title}"]
    out += [f"# Session of {a['what'].encode('ascii', 'replace').decode()}: export {a['env']}='{n}: ...'"
            for a in data["accounts"].values() for n in a["needs"][:1]]
    out.append(_CURL)
    who = {s["who"] for _, s in steps}
    out += [f"need {a['env']} {shlex.quote(', '.join(a['needs']))}" for label, a in data["accounts"].items() if label in who]
    if data["writes"]:
        out.append("[ \"${1:-}\" = --allow-writes ] || tell 'cannot tell' 'the request may change data: read this file, then add --allow-writes'")
    heads = [f"{k}: {v}" for k, v in signs["headers"] if "#" not in v]
    def any_(key):
        return "yes" if any((s["response"] or {}).get(key) for _, s in steps) else "no"
    out += [f"proof_status={signs['status']}", f"login={any_('login')}", f"wall={any_('wall')}",
            f"in_body=({' '.join(map(_shell, signs['text'])) or chr(39) * 2})", f"in_head=({' '.join(map(_shell, heads)) or chr(39) * 2})"]
    enough = 2 * len(signs["text"]) >= min(len(signs["marks"]), 6) and len(heads) == len(signs["headers"])
    for n, (role, s) in enumerate(steps):
        r, name = s["request"], f"{role}{n}" if role != "proof" else role
        words = ["-X", r["method"]] if r["method"] != "HEAD" else ["-I"]
        for k, v in r["headers"]:
            words += ["-H", f"{k}: {v}" if v else f"{k};"]
        if r["body"]:
            words += ["--data-raw", r["body"]]
        was = s["response"]["status"] if s["response"] else "any"
        account = data["accounts"].get(s["who"], {"env": "''", "needs": []})
        only = shlex.quote(account["needs"][0] if len(account["needs"]) == 1 else "")
        out.append(f"ask {name} {account['env']} {only} {was} {' '.join(map(_shell, words))} --url {_shell(r['url'])}")
        if role != "proof":
            out.append(f"{{ {'true' if enough else 'false'} && shown {name}; }} && tell 'cannot tell' 'the {role} request gets the same answer, so it proves nothing'")
    if not enough:
        out.append("tell 'cannot tell' 'what sets the answer apart is not plain text: use the Python script or compare by hand'")
    out += ["shown proof && tell 'reproduced' 'the recorded proof came back'",
            "tell 'cannot tell' 'what was recorded may change by itself'" if signs["loose"] else
            "tell 'cannot tell' 'the proof did not come back, but the data itself may be gone: the Python script checks that too'"
            if any(s["role"] == "reference" for s in data["compare"]) else
            "tell 'not reproduced' 'the recorded proof did not come back, the comparison requests did'"]
    return "\n".join(out) + "\n"
