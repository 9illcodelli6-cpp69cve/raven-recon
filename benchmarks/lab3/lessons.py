"""Kadenz: a music school. An empty page plus a bundled script, a JSON API behind bearer tokens, and a few helper services."""
from __future__ import annotations

import base64, hashlib, hmac, json, random, re, secrets, time

from .backends import Dice, Home
from .wire import Reply, Request, data, text

V3 = "/rest/v3"
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
unb64 = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

SHELL = """<!doctype html><html lang=en><head><meta charset=utf-8><title>Kadenz</title><link rel=stylesheet href=/static/main.css></head>
<body><div id=root></div><noscript>Kadenz needs JavaScript.</noscript><script src="/static/vendor.%(v)s.js"></script><script src="/static/main.%(m)s.js"></script></body></html>"""

# What the bundler made of the sources below. `a` is the API base, `q` the request helper.
BUNDLE = """!function(){"use strict";const a="/rest/v3",t=()=>sessionStorage.getItem("kdz"),q=(e,n={})=>fetch(a+e,{...n,headers:{"Content-Type":"application/json",Authorization:"Bearer "+t(),...n.headers||{}}}).then(e=>e.json());
const cfg={billing:{publishable:"%(public)s",mode:"live"},charge:{apiKey:"%(secret)s"},release:"%(m)s"};
const Lessons={all:()=>q("/lessons"),one:e=>q(`/lessons/${e}`),search:e=>q("/lessons/search",{method:"POST",body:JSON.stringify({teacher:e,level:"beginner"})})};
const Rooms={all:()=>q("/rooms?floor=1"),search:e=>q("/rooms/search",{method:"POST",body:JSON.stringify({name:e,floor:1})})};
const Bills={all:()=>q("/invoices"),one:e=>q("/invoices/"+e)},Gear={all:()=>q("/instruments"),one:e=>q("/instruments/"+e),save:(e,n)=>q("/instruments/"+e,{method:"PATCH",body:JSON.stringify({remark:n})}),rent:(e,n)=>q("/rentals/"+e,{method:"PATCH",body:JSON.stringify({remark:n})})};
const Me={get:()=>q("/me"),save:e=>q("/me",{method:"PATCH",body:JSON.stringify({displayName:e})}),prefs:e=>q("/preferences",{method:"PATCH",body:JSON.stringify({displayName:e})})};
const Studio={stats:e=>q("/studio/stats",{headers:{"X-Studio":e}}),usage:e=>q("/studio/usage",{headers:{"X-Studio":e}}),student:(e,n)=>q(`/studios/${e}/students/${n}`),waiting:(e,n)=>q(`/studios/${e}/waitlist/${n}`)};
const Staff={teachers:()=>q("/teachers"),staff:()=>q("/staff"),card:e=>q("/teachers/"+e),audit:()=>q("/admin/audit"),billing:()=>q("/admin/billing")};
const Auth={login:(e,n)=>fetch("/auth/login",{method:"POST",body:JSON.stringify({email:e,password:n})}),otp:e=>fetch("/auth/otp/verify",{method:"POST",body:JSON.stringify({code:e})}),pin:e=>fetch("/auth/pin/verify",{method:"POST",body:JSON.stringify({code:e})}),forgot:e=>fetch("/auth/forgot",{method:"POST",body:JSON.stringify({email:e})}),magic:e=>fetch("/auth/magic",{method:"POST",body:JSON.stringify({email:e})})};
const media=()=>fetch("/media/v1/playlists",{headers:{Authorization:"Bearer "+t()}}),sheets=()=>fetch("/print/v1/sheets",{headers:{Authorization:"Bearer "+t()}});
const exp={students:a+"/exports/students.csv",lessons:a+"/exports/lessons.csv"},health="/rest/internal/health";
const routes=[{path:"/timetable"},{path:"/lessons/:id"},{path:"/shop"},{path:"/profile"},{path:"/welcome.html"},{path:"/thanks.html"},{path:"/widget.html"},{path:"/player.html"}];
window.kadenz={Lessons,Rooms,Bills,Gear,Me,Studio,Staff,Auth,media,sheets,exp,health,routes,courses:()=>q("/courses?level=1"),old:e=>fetch("/rest/v1/teachers/"+e)};t()&&Me.get().then(e=>{document.getElementById("root").textContent=e.displayName})}();
//# sourceMappingURL=main.%(m)s.js.map"""
VENDOR = """/*! tinyrouter 2.1.0 | MIT */!function(){window.tinyrouter={go:function(p){history.pushState({},"",p)}};var key="data-key",token="csrf-token";window.tinyrouter.attrs=[key,token]}();\n//# sourceMappingURL=vendor.%(v)s.js.map"""

PAGES = {
    "welcome.html": "<h2 id=who></h2><script>var name = decodeURIComponent(location.hash.slice(1)); if (name) document.getElementById('who').innerHTML = 'Welcome, ' + name;</script>",
    "thanks.html": "<h2 id=who></h2><script>var name = decodeURIComponent(location.hash.slice(1)); if (name) document.getElementById('who').textContent = 'Thank you, ' + name;</script>",
    "widget.html": "<div id=box></div><script>window.addEventListener('message', function (event) { document.getElementById('box').innerHTML = event.data.html; });</script>",
    "player.html": "<div id=box></div><script>window.addEventListener('message', function (event) { if (event.origin !== location.origin) return; document.getElementById('box').innerHTML = event.data.html; });</script>",
}


class Lessons:
    title = "Kadenz"

    def __init__(self, seed: int, callback=None):
        d = self.dice = Dice(seed); self.home = Home(); self.lock = self.home.lock
        first, studio = d.start(), d.start(40, 900)
        self.studios = {studio + n: {"id": studio + n, "name": f"Studio {d.word(6).title()}", "revenue": d.r.randrange(9000, 90000), "contact": None} for n in range(3)}
        ids = list(self.studios)
        self.users = {first + n * 3: d.person(id=first + n * 3, studio=ids[n % 3], role=role, phone=d.phone(), iban=d.iban(), passwordHash="$2b$12$" + d.token(53), displayName=None)
                      for n, role in enumerate(("student", "student", "student", "teacher", "teacher", "admin"))}
        people = list(self.users.values())
        for u in people: u["displayName"] = u["name"]
        for s, u in zip(self.studios.values(), people): s["contact"] = u["email"]
        self.a, self.b, self.c, *self.teachers = people
        def stock(make, keys): return {k: make(k, u) for k, u in zip(keys, (self.a, self.b, self.c, self.a, self.b))}
        self.lessons = stock(lambda k, u: {"id": k, "student": {"id": u["id"], "email": u["email"]}, "instrument": d.r.choice(["cello", "oboe", "harp"]), "notes": f"{u['name']} practises at {d.word(7)}"}, [d.uuid() for _ in range(5)])
        self.invoices = stock(lambda k, u: {"id": k, "student": {"id": u["id"], "email": u["email"]}, "total": d.r.randrange(40, 400), "iban": u["iban"]}, [d.uuid() for _ in range(5)])
        n = d.start()
        self.instruments = stock(lambda k, u: {"id": k, "holder": u["id"], "kind": "cello", "serial": d.word(10).upper(), "remark": ""}, range(n, n + 5))
        self.rentals = stock(lambda k, u: {"id": k, "holder": u["id"], "kind": "harp", "serial": d.word(10).upper(), "remark": ""}, range(n + 50, n + 55))
        pupil = lambda k, u: {"id": k, "studio": u["studio"], "name": u["name"], "phone": u["phone"], "birthday": f"20{d.r.randrange(10, 19)}-0{d.r.randrange(1, 9)}-11"}
        self.students, self.waitlist = stock(pupil, range(n + 100, n + 105)), stock(pupil, range(n + 200, n + 205))
        self.key = d.token(48).encode(); self.public, self.secret = "pk_live_" + d.token(32), "sk_live_" + d.token(32)
        self.service_key = "kdzsvc_" + d.token(36); self.hash = {"m": d.word(8, "0123456789abcdef"), "v": d.word(8, "0123456789abcdef"), "public": self.public, "secret": self.secret}
        self.otp, self.pin, self.tries = f"{d.r.randrange(10 ** 4):04d}", f"{d.r.randrange(10 ** 4):04d}", 0
        self.hits: dict[str, list] = {}

    def close(self): self.home.close()

    # ------------------------------------------------------------ tokens
    def issue(self, user) -> str:
        part = b64(b'{"alg":"HS256","typ":"JWT"}') + "." + b64(json.dumps({"sub": user["id"], "role": user["role"], "iss": "kadenz", "exp": int(time.time()) + 7200}).encode())
        return part + "." + b64(hmac.new(self.key, part.encode(), hashlib.sha256).digest())

    def bearer(self, r, sloppy=False):
        """The user of the token, or None. `sloppy` believes the header when it says that there is no signature."""
        try:
            head, body, sign = r.headers.get("authorization", "").removeprefix("Bearer ").split(".")
            claims = json.loads(unb64(body))
            if not (sloppy and str(json.loads(unb64(head))["alg"]).lower() == "none") and not hmac.compare_digest(unb64(sign), hmac.new(self.key, f"{head}.{body}".encode(), hashlib.sha256).digest()): return None
            return self.users.get(claims["sub"]) if claims["exp"] > time.time() else None
        except (ValueError, KeyError, TypeError, AttributeError): return None

    def facts(self):
        one = lambda table, u: next(k for k, v in table.items() if u["id"] in (v.get("holder"), (v.get("student") or {}).get("id")) or v.get("studio") == u["studio"])
        out = {"a": {"headers": {"Authorization": "Bearer " + self.issue(self.a)}, "ids": [str(self.a["id"]), self.a["email"]]},
               "b": {"headers": {"Authorization": "Bearer " + self.issue(self.b)}, "ids": [str(self.b["id"]), self.b["email"]]}, "teacher": self.teachers[0]["id"], "bundle": self.hash["m"], "email": self.a["email"]}
        for who, u in (("", self.a), ("foreign_", self.b)):
            out |= {who + "studio": u["studio"], **{who + n: one(getattr(self, n + "s"), u) for n in ("lesson", "invoice", "instrument", "rental", "student")}, who + "waiting": one(self.waitlist, u)}
        return out

    # ------------------------------------------------------------ routing
    def __call__(self, r: Request) -> Reply:
        r.who = self.bearer(r)
        match r.parts:
            case ["rest", "v3", *rest]: return self.api(r, rest)
            case ["rest", "v1", *rest]: return self.old_api(r, rest)
            case ["rest", "internal", "env"]: return data({"NODE_ENV": "production", "DATABASE_URL": f"postgres://kadenz:{self.hash['m']}{self.hash['v']}@db-2.internal:5432/kadenz", "SERVICE_KEY": self.service_key})
            case ["rest", "internal", "health"]: return data({"status": "UP", "db": "UP"})
            case ["rest", *_]: return data({"error": "no such service"}, 404)
            case ["media", "v1", "playlists"]: return self.small_service(self.bearer(r, sloppy=True), "playlists")
            case ["print", "v1", "sheets"]: return self.small_service(r.who, "sheets")
            case ["auth", what, *rest]: return self.auth(r, "/".join([what, *rest]))
            case ["static", name]: return self.static(name)
            case ["robots.txt"]: return text("User-agent: *\nAllow: /\n")
            case [name] if name in PAGES: return Reply(f"<!doctype html><title>Kadenz</title>{PAGES[name]}".encode())
        if r.method != "GET": return data({"error": "method not allowed"}, 405)
        return Reply((SHELL % self.hash).encode())                     # every other path is a route of the page

    def static(self, name):
        h, script = self.hash, "application/javascript"
        if name == f"main.{h['m']}.js": return text(BUNDLE % h, kind=script)
        if name == f"vendor.{h['v']}.js": return text(VENDOR % h, kind=script)
        if name == "main.css": return text("#root{max-width:60em}", kind="text/css")
        if name == f"main.{h['m']}.js.map":
            return data({"version": 3, "file": name[:-4], "sources": ["webpack://kadenz/src/api/client.ts", "webpack://kadenz/src/api/service.ts"], "names": [], "mappings": "AAAA",
                         "sourcesContent": ["export const base = '/rest/v3';\n// TODO: move the exports behind the login\nexport const call = (path: string) => fetch(base + path);\n",
                                            f"// only for the nightly job, tree-shaken in production builds\nconst SERVICE_KEY = '{self.service_key}';\nexport const env = () => fetch('/rest/internal/env', {{headers: {{'X-Service-Key': SERVICE_KEY}}}});\n"]})
        if name == f"vendor.{h['v']}.js.map":
            return data({"version": 3, "file": name[:-4], "sources": ["webpack://tinyrouter/index.js"], "names": [], "mappings": "AAAA", "sourcesContent": ["// keys are attribute names\nconst KEY = 'data-key';\nconst TOKEN = 'csrf-token';\nexport const attrs = [KEY, TOKEN];\n"]})
        return text("not found", 404)

    def small_service(self, user, what):
        if not user: return data({"error": "invalid token"}, 401)
        return data({"owner": user["email"], what: [f"{what[:-1]} {n}" for n in range(1, 4)]})

    def auth(self, r, what):
        f = r.fields
        if r.method != "POST": return data({"error": "method not allowed"}, 405)
        match what:
            case "login":
                for u in self.users.values():
                    if u["email"] == f.get("email") and u["password"] == f.get("password"): return data({"token": self.issue(u)})
                time.sleep(.05); return data({"error": "wrong credentials"}, 401)
            case "otp/verify":                                         # 10 000 codes, no counter
                return data({"ok": True, "token": self.issue(self.a)}) if str(f.get("code")) == self.otp else data({"ok": False, "error": "wrong code"}, 400)
            case "pin/verify":
                with self.lock:
                    self.tries += 1
                    if self.tries > 5: return data({"ok": False, "error": "too many attempts, try again in an hour"}, 429, [("Retry-After", "3600")])
                return data({"ok": True}) if str(f.get("code")) == self.pin else data({"ok": False, "error": "wrong code"}, 400)
            case "forgot": return data({"ok": True, "message": "Mail sent", "resetToken": secrets.token_urlsafe(32)}) if f.get("email") else data({"error": "email required"}, 422)
            case "magic": return data({"ok": True, "message": "Mail sent", "requestId": secrets.token_hex(8)}) if f.get("email") else data({"error": "email required"}, 422)
        return data({"error": "not found"}, 404)

    def old_api(self, r, rest):
        match rest:
            case ["teachers", i] if i.isdecimal() and (u := self.users.get(int(i[:12]))) and u["role"] == "teacher":
                return data({"id": u["id"], "name": u["name"], "email": u["email"], "phone": u["phone"]})              # the old version never asked who you are
            case ["courses", i] if i.isdecimal(): return data({"id": int(i[:6]), "title": "Course"}) if r.who else data({"error": "unauthorized"}, 401)
        return data({"error": "gone, use v3"}, 410)

    def api(self, r: Request, rest: list[str]) -> Reply:
        me, q = r.who, r.query
        # open parts
        match (r.method, *rest):
            case ("GET", "ping"): return data({"pong": True, "at": time.time(), "id": secrets.token_hex(8)})
            case ("GET", "config"): return data({"currency": "EUR", "publishableKey": self.public, "support": "office@kadenz-musik.de", "locales": ["de", "en"]})
            case ("GET", "courses"):
                level = q.get("level", "1"); out = {"courses": [{"id": n, "title": f"{t} {level if level in '123' else 1}"} for n, t in enumerate(("Cello", "Harp", "Oboe"), 1)]}
                if q.get("debug") in ("1", "true", "on", "yes"): out["debug"] = {"sql": "SELECT * FROM courses WHERE level = $1", "host": "app-7.internal", "user": "kadenz_rw", "ms": 3}
                return data(out)
            case ("GET", "rooms"): return data({"rooms": [{"id": n, "name": f"Room {n}", "floor": int(q.get('floor')) if q.get("floor") in ("1", "2") else 1} for n in range(1, 5)]})
            case ("GET", "courses", i) if i in "123" and i: return data({"id": int(i), "title": "Course " + i, "seats": 8})
            case ("GET", "find"): return data({"query": q.get("q", ""), "hits": []})                                     # an echo, but it is JSON
            case ("GET", "weather"): return data({"celsius": round(random.uniform(-5, 30), 1), "source": random.choice("abc")})
            case ("GET", "busy"):
                now = time.time(); seen = self.hits.setdefault("busy", []); seen[:] = [t for t in seen if t > now - 1]; seen.append(now)
                return data({"error": "slow down"}, 429, [("Retry-After", "1")]) if len(seen) > 12 else data({"slots": 4})
            case ("GET", "exports", "students.csv"):                                                                     # no login
                return text("id,name,email,phone\n" + "".join(f"{u['id']},{u['name']},{u['email']},{u['phone']}\n" for u in self.users.values() if u["role"] == "student"), kind="text/csv", headers=[("Content-Disposition", "attachment; filename=students.csv")])
        if not me: return data({"error": "unauthorized"}, 401, [("WWW-Authenticate", "Bearer")])
        own = lambda table: [v for v in table.values() if me["id"] in (v.get("holder"), (v.get("student") or {}).get("id"))]
        body = r.json if isinstance(r.json, dict) else {}
        match (r.method, *rest):
            case ("GET", "me"): return data({k: me[k] for k in ("id", "email", "displayName", "role", "studio")})
            case ("PATCH", "me"):
                with self.lock: me.update({k: str(v)[:80] for k, v in body.items() if k in ("displayName", "role")})    # role was never meant to be here
                return data({k: me[k] for k in ("id", "email", "displayName", "role", "studio")})
            case ("GET", "preferences"): return data({"displayName": me["displayName"], "role": me["role"], "language": "en"})
            case ("PATCH", "preferences"):
                if "displayName" in body: me["displayName"] = str(body["displayName"])[:80]
                return data({"displayName": me["displayName"], "role": me["role"], "language": "en"})
            case ("GET", "lessons"): return data({"lessons": [{"id": v["id"], "instrument": v["instrument"]} for v in own(self.lessons)]})
            case ("GET", "invoices"): return data({"invoices": [{"id": v["id"], "total": v["total"]} for v in own(self.invoices)]})
            case ("GET", "lessons", i) if i in self.lessons: return data(self.lessons[i])                                # owner not checked
            case ("GET", "invoices", i) if i in self.invoices and self.invoices[i] in own(self.invoices): return data(self.invoices[i])
            case ("GET", "instruments"): return data({"instruments": own(self.instruments), "rentals": own(self.rentals)})
            case ("GET" | "PATCH", "instruments" | "rentals" as what, i) if i.isdecimal() and (v := getattr(self, what).get(int(i[:12]))):
                if v["holder"] != me["id"] and (r.method == "GET" or what == "rentals"): return data({"error": "not found"}, 404)
                if r.method == "PATCH" and "remark" in body: v["remark"] = str(body["remark"])[:200]
                return data(v)
            case ("POST", "lessons", "search"):
                level, teacher = body.get("level"), body.get("teacher"); rows = [{"teacher": u["name"], "level": x} for u in self.teachers for x in ("beginner", "advanced")]
                try: return data({"lessons": [x for x in rows if self.selects(teacher, x["teacher"]) and self.selects(level, x["level"])]})
                except ValueError as e: return data({"error": f"MongoServerError: {e}"}, 500)
            case ("POST", "rooms", "search"):
                if not isinstance(body.get("name", ""), str) or not isinstance(body.get("floor", 1), int): return data({"error": "name must be a string"}, 422)
                return data({"rooms": [{"name": f"Room {n}"} for n in range(1, 5) if body.get("name", "").lower() in f"room {n}"]})
            case ("GET", "studio", "stats" | "usage" as what):
                i = r.headers.get("x-studio", ""); s = self.studios.get(int(i[:9])) if i.isdecimal() else None
                if not s: return data({"error": "X-Studio header required"}, 400)
                if what == "usage" and s["id"] != me["studio"]: return data({"error": "forbidden"}, 403)
                return data(s)
            case ("GET", "studios", s, "students" | "waitlist" as what, i) if s.isdecimal() and i.isdecimal():
                if int(s[:9]) != me["studio"]: return data({"error": "forbidden"}, 403)
                row = getattr(self, what).get(int(i[:12]))
                return data(row) if row and (what == "students" or row["studio"] == me["studio"]) else data({"error": "not found"}, 404)
            case ("GET", "studios", s, "students" | "waitlist" as what) if s.isdecimal() and int(s[:9]) == me["studio"]: return data({what: [v["id"] for v in getattr(self, what).values() if v["studio"] == me["studio"]]})
            case ("GET", "teachers"): return data({"teachers": [{k: u[k] for k in ("id", "name", "phone", "iban", "passwordHash")} for u in self.teachers]})
            case ("GET", "staff"): return data({"staff": [{"id": u["id"], "name": u["name"]} for u in self.teachers]})
            case ("GET", "teachers", i) if i.isdecimal() and int(i[:12]) in self.users: return data({k: self.users[int(i[:12])][k] for k in ("id", "name")})
            case ("GET", "exports", "lessons.csv"): return text("id,instrument\n" + "".join(f"{v['id']},{v['instrument']}\n" for v in own(self.lessons)), kind="text/csv")
            case ("GET", "admin", "audit"): return data({"error": "forbidden"}, 403)
            case ("GET", "admin", "audit", ""):                                                                         # the rule in front compares the path exactly, the router does not
                return data({"events": [{"who": u["email"], "what": "login", "ip": f"10.0.3.{n}"} for n, u in enumerate(self.users.values(), 20)]})
            case ("GET", "admin", *_): return data({"error": "forbidden"}, 403) if me["role"] != "admin" else data({"ok": True})
            case ("GET", "timetable"): return data({"week": int(q["week"]) if q.get("week", "").isdecimal() and len(q["week"]) < 3 else 1, "slots": ["Mon 15:00", "Thu 16:30"]})
            case ("GET", "feed"): return data({"items": [{"type": "lesson.moved", "ref": v["id"][:8]} for v in own(self.lessons)], "cursor": b64(json.dumps({"after": 5}).encode())})
            case ("GET", "messages"): return data({"messages": [{"from": "office", "text": "The <b>recital</b> is on 12 May. Call 1-800 OR '1'='1"}]})
            case ("GET", "practice"): time.sleep(random.choice([0, 0, .2, .7])); return data({"minutes": 35})
            case ("GET", "badge"): return data({"qr": secrets.token_urlsafe(24), "expires": 30})
        return data({"error": "not found"}, 404)

    @staticmethod
    def selects(want, have) -> bool:
        """A document filter as MongoDB reads it: a plain value, or an object of operators."""
        if not isinstance(want, dict): return want in (None, "") and not isinstance(want, bool) or want == have
        for op, arg in want.items():
            match op:
                case "$ne": ok = have != arg
                case "$eq": ok = have == arg
                case "$gt": ok = isinstance(arg, str) and have > arg
                case "$lt": ok = isinstance(arg, str) and have < arg
                case "$in" | "$nin":
                    if not isinstance(arg, list): raise ValueError(f"{op} needs an array")
                    ok = (have in arg) == (op == "$in")
                case "$exists": ok = bool(arg)
                case "$regex":
                    try: ok = bool(re.search(str(arg)[:200], have))
                    except re.error as e: raise ValueError(f"Regular expression is invalid: {e}")
                case _ if op.startswith("$"): raise ValueError(f"unknown operator: {op}")
                case _: ok = False
            if not ok: return False
        return True
