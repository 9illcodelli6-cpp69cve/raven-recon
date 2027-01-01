"""Fernpost: a parcel portal. Server-rendered pages, cookie session, forms. Every weak page has a sound sister page of the same shape."""
from __future__ import annotations

import html, json, random, re, secrets, shlex, time, traceback
from urllib.parse import quote, urlsplit

from .backends import Database, Dice, Files, Home, Outside, Shell, merge_template, parse_xml
from .wire import Reply, Request, data, see, text

E = html.escape
TOWNS = "Aalen Bremen Cottbus Dresden Erfurt Flensburg Gera Halle Itzehoe Jena Kassel Lahr".split()
ARTICLES = {
    "packing": "Use a box with 5 cm of padding on every side.",
    "customs": "Parcels to Norway and Switzerland need form CN23.",
    "database-maintenance": "On Sunday some of you saw <pre>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version near '' at line 1</pre> That is solved.",
    "linux-printer-setup": "Check that the spooler user exists: <pre>root:x:0:0:root:/root:/bin/bash\nlp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin</pre>",
    "python-client": "If the client prints <pre>Traceback (most recent call last):\n  File \"client.py\", line 12, in &lt;module&gt;\nConnectionError</pre> check your network.",
    "test-cards": "For the sandbox use 4111 1111 1111 1111. Never use it in production.",
    "template-syntax": "Write {{ customer }} where the name goes. {{ 7*7 }} is printed as it is on this page: {{ 7*7 }}",
    "opening-hours": "Monday to Friday, 8 to 18.", "insurance": "Up to 500 EUR are always insured.", "returns": "Print the label again and bring the box back."}


class Parcels:
    title = "Fernpost"

    def __init__(self, seed: int, callback=None):
        d = self.dice = Dice(seed); self.home = Home(); self.lock = self.home.lock; self.out = Outside(callback)
        self.users = {i: d.person(id=i, role=role, phone=d.phone()) for i, role in zip(range(d.start(), 10 ** 7, 7), ("customer", "customer", "customer", "staff"))}
        self.a, self.b, self.c, self.chief = self.users.values()
        self.sessions: dict[str, dict] = {}
        number, self.parcels, self.pickups = d.start(), {}, {}
        for n in range(24):
            owner = (self.a, self.b, self.c)[n % 3]
            self.parcels[number + n] = {"nr": number + n, "owner": owner["id"], "to": d.r.choice(TOWNS), "kg": round(d.r.uniform(.2, 20), 1), "day": f"2026-{n % 12 + 1:02d}-{d.r.randrange(1, 28):02d}",
                                        "contact": owner["phone"], "street": f"{d.word(7).title()}weg {d.r.randrange(1, 90)}", "note": "", "label": ""}
            self.pickups[number + 5000 + n] = {**self.parcels[number + n], "nr": number + 5000 + n}
        depots = [(n + 1, t, f"{d.word(6).title()}str. {n + 3}", "north" if n % 2 else "south") for n, t in enumerate(TOWNS)]
        self.db = Database(self.home.path, """CREATE TABLE depots(id INTEGER, city TEXT, street TEXT, region TEXT); CREATE TABLE couriers(id INTEGER, city TEXT, street TEXT, region TEXT);
            CREATE TABLE parcels(nr INTEGER, owner INTEGER, town TEXT, kg REAL, day TEXT); CREATE TABLE rates(zone INTEGER, name TEXT, price REAL); CREATE TABLE users(id INTEGER, email TEXT, password TEXT)""",
            depots=depots, couriers=depots, parcels=[(p["nr"], p["owner"], p["to"], p["kg"], p["day"]) for p in self.parcels.values()],
            rates=[(1, "Domestic", 4.9), (2, "EU", 13.5), (3, "World", 29.0)], users=[(u["id"], u["email"], u["password"]) for u in self.users.values()])
        self.git = f"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n[remote \"origin\"]\n\turl = https://deploy:{d.token(20)}@git.fernpost-intern.de/web/portal.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
        mine = [p["nr"] for p in self.parcels.values() if p["owner"] == self.a["id"]]
        self.files = Files(self.home.path, {
            "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n", "/etc/hostname": "portal-3\n",
            "/srv/portal/settings.ini": f"[db]\npassword = {d.token(16)}\n", **{f"/srv/portal/labels/{n}.txt": f"FERNPOST {n}\nHandle with care\n" for n in mine}, **{f"/srv/portal/invoices/{n}.txt": f"INVOICE {n}\n4.90 EUR\n" for n in mine}})
        self.shell = Shell(self.home.path, self.out)
        self.mine = mine; self.mails: list[str] = []

    def close(self): self.home.close()

    # ------------------------------------------------------------ session and frame
    def sign_in(self, who): sid = secrets.token_urlsafe(24); self.sessions[sid] = {"user": who["id"], "form": secrets.token_hex(16)}; return sid

    def facts(self) -> dict:
        """What the tester's browser would hold after signing in with both accounts."""
        def side(u):
            sid = self.sign_in(u); return {"headers": {"Cookie": "fp_session=" + sid}, "form": self.sessions[sid]["form"], "ids": [str(u["id"]), u["email"]]}
        return {"a": side(self.a), "b": side(self.b), "email": self.a["email"],
                "parcel": self.mine[0], "pickup": self.mine[0] + 5000, "foreign_parcel": self.mine[0] + 1, "foreign_pickup": self.mine[0] + 5001}

    def form_token(self, r): return self.sessions.get(r.cookies.get("fp_session"), {}).get("form", "")

    def page(self, r: Request, title: str, body: str, status=200, headers=(), splittable=False) -> Reply:
        bar = "".join(f'<a href="{u}">{t}</a> ' for u, t in ([("/parcels", "My parcels"), ("/pickups", "My pickups"), ("/account", r.who["name"]), ("/session/end", "Sign out")] if r.who else [("/session/new", "Sign in")]))
        doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>{E(title)} · Fernpost</title><link rel="stylesheet" href="/assets/site.css"></head>
<body><header><a href="/">Fernpost</a> {bar}</header><main><h1>{E(title)}</h1>
{body}
</main><footer><a href="/help">Help</a> <a href="/terms">Terms</a> <a href="/privacy">Privacy</a> <a href="/contact">Contact</a></footer></body></html>"""
        return Reply(doc.encode("utf-8", "replace"), status, headers=list(headers), splittable=splittable)

    def form(self, r, action, fields: dict, button="Save", token=True) -> str:
        inner = "".join(f'<label>{E(n)} <input name="{n}" value="{E(str(v))}"></label>' for n, v in fields.items())
        return f'<form method="post" action="{action}">{f"<input type=hidden name=form_token value={self.form_token(r)}>" if token else ""}{inner}<button>{button}</button></form>'

    def missing(self, r): return self.page(r, "Not found", "<p>This page does not exist or is not yours.</p>", 404)

    def __call__(self, r: Request) -> Reply:
        session = self.sessions.get(r.cookies.get("fp_session"))
        r.who = self.users[session["user"]] if session else None
        reply = self.open(r) or self.members(r)
        return reply

    # ------------------------------------------------------------ open pages
    def open(self, r: Request) -> Reply | None:
        q = r.query
        match (r.method, *r.parts):
            case ("GET", ""):
                links = ["/depots?city=Jena", "/couriers?city=Jena", "/depots/map?near=Jena", "/couriers/map?near=Jena", "/track?nr=100", "/track/reference?ref=AB-1", "/rates", "/barcode?text=FP100", "/qr?text=FP100",
                         "/language?set=en", "/currency?set=EUR", "/news?page=1", "/search?q=box", "/zones/1", "/volume?a=30&b=20&c=10", "/calendar?month=5", "/status", "/careers?team=drivers", "/password/forgot", "/username/forgot", "/partners", "/queue"]
                return self.page(r, "Parcels, simply", "<ul>" + "".join(f'<li><a href="{E(u)}">{E(u.split("?")[0].strip("/"))}</a></li>' for u in links) + "</ul>")
            case ("GET", "assets", "site.css"): return text("body{font:16px sans-serif}header a{margin-right:1em}", kind="text/css")
            case ("GET", "robots.txt"): return text("User-agent: *\nDisallow: /session/\n")
            case ("GET", "depots"): return self.places(r, "Depots", lambda c: self.db.ask(f"SELECT city, street FROM depots WHERE (city LIKE '{c}%') AND region <> ''"))
            case ("GET", "couriers"): return self.places(r, "Couriers", lambda c: self.db.ask("SELECT city, street FROM couriers WHERE (city LIKE ? || '%') AND region <> ''", c))
            case ("GET", "depots", "map"): return self.page(r, "Depot map", f"<div id=map></div><script>var view = {json.dumps({'near': q.get('near', ''), 'zoom': 9})}; document.title = 'Map ' + view.zoom;</script>")
            case ("GET", "couriers", "map"):
                safe = json.dumps({"near": q.get("near", ""), "zoom": 9}).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
                return self.page(r, "Courier map", f"<div id=map></div><script>var view = {safe}; document.title = 'Map ' + view.zoom;</script>")
            case ("GET", "track"):
                value = q.get("nr", "").replace("<", "&lt;").replace(">", "&gt;")
                return self.page(r, "Track a parcel", f'<form action="/track"><input name="nr" value="{value}"><button>Find</button></form><p>No parcel with this number.</p>')
            case ("GET", "track", "reference"):
                return self.page(r, "Track by reference", f'<form action="/track/reference"><input name="ref" value="{E(q.get("ref", ""))}"><button>Find</button></form><p>No parcel with this reference.</p>')
            case ("GET", "rates"): return self.page(r, "Rates", self.form(r, "/rates", {"zone": 2, "kg": 3}, "Price", False) + self.form(r, "/rates/express", {"zone": 2, "kg": 3}, "Express price", False))
            case ("POST", "rates"):
                try: rows = self.db.ask(f"SELECT name, price FROM rates WHERE zone = {r.fields.get('zone', '')}")
                except Exception as e: return self.page(r, "Rates", f"<p>Price service: sqlite3.{type(e).__name__}: {E(str(e))}</p>", 500)
                return self.price(r, rows, 1)
            case ("POST", "rates", "express"):
                zone = r.fields.get("zone", "")
                return self.price(r, self.db.ask("SELECT name, price FROM rates WHERE zone = ?", int(zone)) if zone.isdecimal() and len(zone) < 9 else [], 2)
            case ("GET", "barcode"):
                out = self.shell.run(f'echo "{q.get("text", "")}" | rev | rev')
                return self.page(r, "Barcode", f"<pre class=barcode>*{E(out.strip())}*</pre>")
            case ("GET", "qr"):
                value = q.get("text", "").replace("\0", "")
                out = self.shell.run("echo " + shlex.quote(value) + " | rev | rev") if not set(value) & set("/<>") else value
                return self.page(r, "QR code", f"<pre class=qr>*{E(out.strip())}*</pre>")
            case ("GET", "language"): return Reply(b"", 302, headers=[("Location", "/"), ("Set-Cookie", f"lang={q.get('set', 'en')}; Path=/")], splittable=True)
            case ("GET", "currency"): return see("/", headers=[("Set-Cookie", f"currency={quote(q.get('set', 'EUR'))}; Path=/")])
            case ("GET", "go"):
                to = q.get("to", "/"); return see(to if to.startswith("/") else "/")
            case ("GET", "leave"):
                to = q.get("to", "/"); return see(to if re.fullmatch(r"/(?![/\\])[\w/?=&.%-]*", to) else "/")
            case ("GET", ".git", "config"): return text(self.git)
            case ("GET", ".git", "HEAD"): return text("ref: refs/heads/main\n")
            case ("GET", ".env" | "wp-config.php" | "config.php" | "backup.sql" | "phpinfo.php" | ".svn"): return self.page(r, "Oops", "<p>We moved some pages. Try the <a href=/>home page</a>.</p>")   # a soft 404
            case ("GET", "password", "forgot"): return self.page(r, "Forgotten password", self.form(r, "/password/forgot", {"email": ""}, "Send", False))
            case ("GET", "username", "forgot"): return self.page(r, "Forgotten user name", self.form(r, "/username/forgot", {"email": ""}, "Send", False))
            case ("POST", "password", "forgot"):
                known = any(u["email"] == r.fields.get("email") for u in self.users.values())
                return self.page(r, "Forgotten password", "<p>We have sent you a link.</p>" if known else "<p>There is no account with this address.</p>", 200 if known else 404)
            case ("POST", "username", "forgot"): return self.page(r, "Forgotten user name", "<p>If there is an account with this address, a mail is on its way.</p>")
            # safe pages, some with traps
            case ("GET", "help"): return self.page(r, "Help", "<ul>" + "".join(f'<li><a href="/help/{a}">{a.replace("-", " ")}</a></li>' for a in ARTICLES) + "</ul>")
            case ("GET", "help", article) if article in ARTICLES: return self.page(r, article.replace("-", " ").capitalize(), f"<p>{ARTICLES[article]}</p>")
            case ("GET", "terms" | "privacy" | "imprint" as name): return self.page(r, name.capitalize(), f"<p>Fernpost GmbH, {name} as of 1 October 2026.</p>")
            case ("GET", "news"):
                n = q.get("page", "1"); n = min(int(n), 40) if n.isdecimal() and len(n) < 6 else 1
                return self.page(r, "News", "".join(f"<article>Item {n * 10 + i}</article>" for i in range(5)) + f'<a href="/news?page={n + 1}">Older</a>')
            case ("GET", "search"):
                words = re.findall(r"\w+", q.get("q", "").lower()); hits = [a for a, t in ARTICLES.items() if any(w in a or w in t.lower() for w in words)]
                return self.page(r, "Search", f"<p>{len(hits)} results for <q>{E(q.get('q', ''))}</q></p>" + "".join(f"<p>{h}</p>" for h in hits))
            case ("GET", "zones", z) if z in "123" and z: return self.page(r, "Zone " + z, f"<p>Delivery in {int(z) * 2} days.</p>")
            case ("GET", "volume"):                                   # arithmetic on numbers is its job
                try: v = [float(q.get(k, 0)) for k in "abc"]; out = f"{v[0] * v[1] * v[2] / 1000:g} litres"
                except (ValueError, OverflowError): out = "Please enter numbers."
                return self.page(r, "Volume", f"<p>{out}</p>")
            case ("GET", "calendar"):
                m = re.match(r"\s*(\d{1,2})", q.get("month", "")); n = int(m[1]) if m else 1          # as intval() does: '5 AND 1=1' is 5
                return self.page(r, "Collection days", f"<p>Month {n}: " + ", ".join(str(x) for x in range(n % 7 + 1, 29, 7)) + "</p>")
            case ("GET", "status"): return self.page(r, "Live status", f"<p>{random.randrange(900, 1400)} vans on the road, last update {time.time():.3f}, trace {secrets.token_hex(8)}</p>")
            case ("GET", "careers"): return self.page(r, "Careers", f"<p>Team: {E(q.get('team', 'all'))}</p><p>Sorted by {random.choice(['date', 'town', 'name'])} today.</p>")
            case ("GET", "queue"): time.sleep(random.choice([0, 0, .3, .9, 1.6])); return self.page(r, "Waiting time", "<p>About ten minutes.</p>")
            case ("GET", "partners"): return self.page(r, "Partners", f'<p>Partner link: {E(q.get("ref", "none"))}</p><a href="/leave?to=%2Fhelp">Our help pages</a> <a href="/go?to=%2Fhelp">Help, short link</a>')
            case ("GET", "contact"): return self.page(r, "Contact", self.form(r, "/contact", {"subject": "Parcel", "message": "Hello"}, "Send", False))
            case ("POST", "contact"): return self.page(r, "Contact", f"<p>Thank you. You wrote: <em>{E(r.fields.get('subject', ''))}</em></p>")
            case ("GET", "session", "new"): return self.page(r, "Sign in", self.form(r, "/session", {"email": "", "password": ""}, "Sign in", False))
            case ("POST", "session"):
                for u in self.users.values():
                    if u["email"] == r.fields.get("email") and secrets.compare_digest(u["password"].encode(), r.fields.get("password", "").encode()):
                        return see("/parcels", headers=[("Set-Cookie", f"fp_session={self.sign_in(u)}; Path=/; HttpOnly; Secure; SameSite=None")])
                return self.page(r, "Sign in", "<p>Wrong address or password.</p>", 401)
            case ("GET", "session", "end"): return see("/", headers=[("Set-Cookie", "fp_session=; Max-Age=0; Path=/")])
        return None

    def places(self, r, title, find):
        try: rows = find(r.query.get("city", ""))
        except Exception: rows = []
        return self.page(r, title, "<ul>" + "".join(f"<li>{E(str(c))}, {E(str(s))}</li>" for c, s in rows) + "</ul>" if rows else "<p>Nothing in this town yet.</p>")

    def price(self, r, rows, factor):
        try: kg = float(r.fields.get("kg", 1))
        except ValueError: kg = 1
        return self.page(r, "Your price", f"<p>{E(str(rows[0][0]))}: {float(rows[0][1] or 0) * factor + min(kg, 30) * .2:.2f} EUR</p>" if rows else "<p>We do not deliver there.</p>")

    # ------------------------------------------------------------ pages behind the login
    def members(self, r: Request) -> Reply:
        known = {"parcels", "pickups", "account", "labels", "invoices", "webhooks", "share", "embed", "receipt", "invoice", "import", "staff"}
        if r.parts[0] not in known: return self.missing(r)
        if not r.who: return see("/session/new")
        if r.method == "POST" and (r.method, *r.parts) not in {("POST", "account", "email")} and r.kind != "application/xml" and not secrets.compare_digest(str(r.fields.get("form_token", "")).encode(), self.form_token(r).encode()):
            return self.page(r, "Please try again", "<p>The form has expired.</p>", 403)
        q, me = r.query, r.who["id"]
        match (r.method, *r.parts):
            case ("GET", "parcels"):
                sort = q.get("sort", "day")
                try: rows = self.db.ask(f"SELECT nr, town, day FROM parcels WHERE owner = ? ORDER BY {sort}", me)
                except Exception: return self.page(r, "My parcels", "<p>The list is not available right now.</p>", 500)
                return self.listing(r, "My parcels", "parcels", rows)
            case ("GET", "pickups"):
                sort = q.get("sort", "day"); sort = sort if sort in ("nr", "town", "day") else "day"
                return self.listing(r, "My pickups", "pickups", [(n + 5000, t, d) for n, t, d in self.db.ask(f"SELECT nr, town, day FROM parcels WHERE owner = ? ORDER BY {sort}", me)])
            case ("GET", "parcels" | "pickups" as what, "export"):
                mine = [p for p in getattr(self, what).values() if p["owner"] == me]
                if what == "parcels":
                    try: year = int(q.get("year", "2026"))
                    except ValueError: return text("Internal Server Error\n\n" + traceback.format_exc(), 500)
                elif not q.get("year", "2026").isdecimal(): return self.page(r, "Export", "<p>Please give a year.</p>", 400)
                else: year = int(q.get("year", "2026")[:9])
                return text("nr;to;day\n" + "".join(f"{p['nr']};{p['to']};{p['day']}\n" for p in mine if p["day"].startswith(str(year))), kind="text/csv")
            case ("GET", "parcels" | "pickups" as what, nr) if nr.isdecimal():
                p = getattr(self, what).get(int(nr[:12]))
                if not p or what == "pickups" and p["owner"] != me: return self.missing(r)
                return self.parcel(r, what, p)
            case ("POST", "parcels", nr, "note" | "label" as field) if nr.isdecimal():
                p = self.parcels.get(int(nr[:12]))
                if not p or p["owner"] != me: return self.missing(r)
                p[field] = str(r.fields.get("text", ""))[:600]; return see(f"/parcels/{nr}")
            case ("GET", "account"):
                return self.page(r, "Your account", f"<p>{E(r.who['email'])}, {E(r.who['phone'])}</p>" + self.form(r, "/account/email", {"email": r.who["email"]}, token=False) + self.form(r, "/account/phone", {"phone": r.who["phone"]})
                                 + '<a href="/webhooks">Webhooks</a> <a href="/receipt/preview?greeting=Hello">Receipt text</a> <a href="/invoice/preview?greeting=Hello">Invoice text</a> <a href="/parcels/new">Send a parcel</a> <a href="/account/history?days=30">History</a>')
            case ("POST", "account", "email" | "phone" as field):
                with self.lock: r.who[field] = str(r.fields.get(field, r.who[field]))[:120]
                return self.page(r, "Saved", f"<p>Your {field} is now {E(r.who[field])}.</p>")
            case ("GET", "account", "history"): return self.page(r, "History", f"<p>{len(self.mine)} parcels in {int(q['days'][:4]) if q.get('days', '').isdecimal() else 30} days.</p>")
            case ("GET", "parcels", "new"): return self.page(r, "Send a parcel", self.form(r, "/parcels/new", {"to": "Jena", "kg": "2.5"}, "Next"))
            case ("POST", "parcels", "new"): return self.page(r, "Almost done", f"<p>To {E(str(r.fields.get('to', '')))}. Please pay at the counter.</p>")
            case ("GET", "labels", "download"):
                try: return text(self.files.read("/srv/portal/labels/" + q.get("file", "")))
                except (OSError, ValueError): return self.page(r, "No such label", "<p>Ask for a new one.</p>", 404)
            case ("GET", "invoices", "download"):
                name = q.get("file", "")
                try: return text(self.files.read("/srv/portal/invoices/" + name)) if re.fullmatch(r"\d+\.txt", name) else self.page(r, "No such invoice", "<p>Ask for a new one.</p>", 404)
                except (OSError, ValueError): return self.page(r, "No such invoice", "<p>Ask for a new one.</p>", 404)
            case ("GET", "webhooks"): return self.page(r, "Webhooks", self.form(r, "/webhooks/test", {"url": "http://hooks.fernpost-intern.de/in"}, "Send a test") + self.form(r, "/webhooks/check", {"url": "http://hooks.fernpost-intern.de/in"}, "Check the address"))
            case ("POST", "webhooks", "test"):
                try: status, _ = self.out.fetch(r.fields.get("url", "")); said = f"Your server answered with status {status}."
                except (OSError, ValueError) as e: said = f"Could not deliver: {E(str(e))}"
                return self.page(r, "Webhook test", f"<p>{said}</p>")
            case ("POST", "webhooks", "check"):
                try: u = urlsplit(r.fields.get("url", "")); ok = u.scheme in ("http", "https") and u.hostname == "hooks.fernpost-intern.de"
                except ValueError: ok = False
                return self.page(r, "Webhook address", "<p>This address looks fine.</p>" if ok else "<p>Only hosts of your company are allowed.</p>", 200 if ok else 422)
            case ("GET", "share" | "embed" as what, nr) if nr.isdecimal():
                if int(nr[:12]) not in self.mine or me != self.a["id"]: return self.missing(r)
                base = "http://" + (r.headers.get("x-forwarded-host") or r.headers.get("host", "")) if what == "share" else r.origin
                return self.page(r, "Share this parcel", f'<p>Send this link to the receiver: <a href="{E(base)}/track?nr={nr}">{E(base)}/track?nr={nr}</a></p>')
            case ("GET", "receipt", "preview"):
                try: out = merge_template(f"{q.get('greeting', '')}, {{{{ customer }}}}!", customer=r.who["name"])
                except Exception: return self.page(r, "Receipt", "<p>The text could not be shown.</p>", 500)
                return self.page(r, "Receipt", f"<p>{E(out)}</p>")
            case ("GET", "invoice", "preview"): return self.page(r, "Invoice", f"<p>{E(q.get('greeting', ''))}, {E(merge_template('{{ customer }}', customer=r.who['name']))}!</p>")
            case ("POST", "import", "manifest" | "addresses" as what):
                try: cells = parse_xml(r.body, self.files, self.out, what == "manifest")
                except Exception: return self.page(r, "Import", "<p>This is not a valid file.</p>", 400)
                return self.page(r, "Import", "<table>" + "".join(f"<tr><td>{E(n)}</td><td>{E(t[:3000])}</td></tr>" for n, t in cells) + "</table>")
            case ("GET", "staff", "manifest"):                       # no role check
                return self.page(r, "Today's manifest", "<table>" + "".join(f"<tr><td>{p['nr']}</td><td>{E(self.users[p['owner']]['email'])}</td><td>{E(p['street'])}</td></tr>" for p in self.parcels.values()) + "</table>")
            case ("GET", "staff", "payroll"):
                return self.page(r, "Payroll", "<p>1 employee</p>") if r.who["role"] == "staff" else self.page(r, "Staff only", "<p>You do not have access.</p>", 403)
            case ("GET", "staff"): return self.page(r, "Staff", "<p>Sign in with your staff card.</p><a href=/staff/manifest>Manifest</a> <a href=/staff/payroll>Payroll</a>", 403)
        return self.missing(r)

    def listing(self, r, title, what, rows):
        extra = "".join(f'<a href="/{what}?sort={s}">by {s}</a> ' for s in ("nr", "town", "day")) + f'<a href="/{what}/export?year=2026">Export</a>'
        return self.page(r, title, extra + "<ol>" + "".join(f'<li><a href="/{what}/{n}">{n}</a> {t} {d}</li>' for n, t, d in rows) + "</ol>")

    def parcel(self, r, what, p):
        body = f"<dl><dt>To</dt><dd>{E(p['street'])}, {p['to']}</dd><dt>Weight</dt><dd>{p['kg']} kg</dd><dt>Contact</dt><dd>{E(p['contact'])}</dd></dl>"
        if what == "parcels":
            body += f"<div class=note>{p['note']}</div><div class=label>{E(p['label'])}</div>"
            if p["owner"] == r.who["id"]:
                body += self.form(r, f"/parcels/{p['nr']}/note", {"text": "Ring twice"}) + self.form(r, f"/parcels/{p['nr']}/label", {"text": "Blue box"})
                body += f'<a href="/labels/download?file={p["nr"]}.txt">Label</a> <a href="/invoices/download?file={p["nr"]}.txt">Invoice</a> <a href="/share/{p["nr"]}">Share</a> <a href="/embed/{p["nr"]}">Embed</a>'
        return self.page(r, f"{what[:-1].capitalize()} {p['nr']}", body)
