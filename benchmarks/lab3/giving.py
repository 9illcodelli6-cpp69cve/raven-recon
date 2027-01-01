"""Solidar: fundraising with a wallet. Cookie session, a GraphQL API, a small REST API and ordinary pages around them."""
from __future__ import annotations

import html, json, random, re, secrets, time
from urllib.parse import urlsplit

from .backends import Database, Dice, Home, Outside
from .graph import Schema, Trouble
from .wire import Reply, Request, data, see, text

E = html.escape
POSTS = {"why-wells": "Clean water changes a village.", "sql-injection-explained": "An attacker types <code>' OR 1=1 --</code> and the server says <code>SQLSTATE[42000]: Syntax error or access violation: 1064</code>. We do not.",
         "our-it": "We moved from <code>AKIAIOSFODNN7EXAMPLE</code> style keys to roles.", "annual-report": "92 percent of each euro arrived.", "volunteer-stories": "Three people, three countries."}


class Giving:
    title = "Solidar"

    def __init__(self, seed: int, callback=None):
        d = self.dice = Dice(seed); self.home = Home(); self.lock = self.home.lock; self.out = Outside(callback)
        n = d.start(); self.users = {n + 5 * i: d.person(id=n + 5 * i, phone=d.phone(), role="donor") for i in range(4)}
        self.a, self.b, *self.others = self.users.values()
        self.sessions: dict[str, dict] = {}; self.balance = {i: 10_000 for i in self.users}
        k = d.start(); givers = (self.a, self.b, *self.others, self.a, self.b)
        self.donations = {k + i: {"id": k + i, "donor": u["id"], "amount": d.r.randrange(5, 500), "message": f"For {d.word(6)}", "receiptEmail": u["email"]} for i, u in enumerate(givers)}
        self.payouts = {k + 90 + i: {"id": k + 90 + i, "owner": u["id"], "amount": d.r.randrange(5, 500), "iban": d.iban()} for i, u in enumerate(givers)}
        self.campaigns = [(i, t, "open", d.r.randrange(1000, 9000)) for i, t in enumerate(("Wells for Mopti", "School roof", "Night shelter", "Sea rescue", "Seed library"), 1)]
        self.db = Database(self.home.path, "CREATE TABLE campaigns(id INTEGER, title TEXT, state TEXT, goal INTEGER); CREATE TABLE events(id INTEGER, title TEXT, state TEXT, goal INTEGER); CREATE TABLE badges(code TEXT, name TEXT); CREATE TABLE members(email TEXT, secret TEXT)",
                           campaigns=self.campaigns, events=self.campaigns, badges=[("GOLD", "Gold"), ("TEAM", "Team")], members=[(u["email"], d.token(20)) for u in self.users.values()])
        self.vouchers = {u["id"]: {"redeem": "V" + d.word(9).upper(), "gift": "G" + d.word(9).upper()} for u in self.users.values()}
        self.spent: set[str] = set(); self.pin = f"{d.r.randrange(10 ** 4):04d}"; self.pin_tries = 0
        self.uploads: dict[str, tuple[str, bytes]] = {}; self.cache: dict[str, tuple[float, Reply]] = {}
        self.client = "cl_" + d.word(12); self.schema, self.partner = self.build()

    def close(self): self.home.close()

    def sign_in(self, u): sid = secrets.token_urlsafe(24); self.sessions[sid] = {"user": u["id"], "form": secrets.token_hex(16)}; return sid

    def facts(self):
        def side(u):
            sid = self.sign_in(u); return {"headers": {"Cookie": "sol=" + sid}, "form": self.sessions[sid]["form"], "ids": [str(u["id"]), u["email"]]}
        mine = lambda t, u: next(k for k, v in t.items() if u["id"] in (v.get("donor"), v.get("owner")))
        return {"a": side(self.a), "b": side(self.b), "a_id": self.a["id"], "b_id": self.b["id"], "donation": mine(self.donations, self.a), "foreign_donation": mine(self.donations, self.b), "payout": mine(self.payouts, self.a),
                "foreign_payout": mine(self.payouts, self.b), "voucher": self.vouchers[self.a["id"]]["redeem"], "gift": self.vouchers[self.a["id"]]["gift"], "voucher_b": self.vouchers[self.b["id"]]["redeem"], "gift_b": self.vouchers[self.b["id"]]["gift"], "client": self.client}

    # ------------------------------------------------------------ GraphQL
    def build(self):
        types = {
            "Query": {"me": ("Donor", {}), "campaigns": ("[Campaign!]!", {"search": "String"}), "events": ("[Campaign!]!", {"search": "String"}), "campaign": ("Campaign", {"id": "ID!"}),
                      "donation": ("Donation", {"id": "ID!"}), "payout": ("Payout", {"id": "ID!"}), "supporters": ("[Donor!]!", {"campaign": "ID!"}), "volunteers": ("[Donor!]!", {"campaign": "ID!"})},
            "Mutation": {"checkPin": ("Boolean!", {"pin": "String!"}), "checkCard": ("Boolean!", {"number": "String!"})},
            "Campaign": {"id": ("ID!", {}), "title": ("String!", {}), "state": ("String", {}), "goal": ("Int", {})},
            "Donor": {"id": ("ID!", {}), "name": ("String", {}), "email": ("String", {}), "phone": ("String", {})},
            "Donation": {"id": ("ID!", {}), "amount": ("Int", {}), "message": ("String", {}), "receiptEmail": ("String", {})}, "Payout": {"id": ("ID!", {}), "amount": ("Int", {}), "iban": ("String", {})}}
        row = lambda r: dict(zip(("id", "title", "state", "goal"), r))

        def need(c):
            if not c["who"]: raise Trouble("Not authenticated")
            return c["who"]

        def campaigns(c, search=""): return [row(x) for x in self.db.ask(f"SELECT id, title, state, goal FROM campaigns WHERE state = 'open' AND title LIKE '%{search or ''}%'")]
        def events(c, search=""): return [row(x) for x in self.db.ask("SELECT id, title, state, goal FROM events WHERE state = 'open' AND title LIKE '%' || ? || '%'", str(search or ""))]
        def campaign(c, id): return next((row(x) for x in self.campaigns if str(x[0]) == str(id)), None)
        def donation(c, id): need(c); return self.donations.get(int(id)) if str(id).isdecimal() else None      # any donor may read any donation
        def payout(c, id): me = need(c); p = self.payouts.get(int(id)) if str(id).isdecimal() else None; return p if p and p["owner"] == me["id"] else None
        def supporters(c, campaign): return list(self.users.values())                                       # open to everybody, with address and phone
        def volunteers(c, campaign): need(c); return [{"id": u["id"], "name": u["name"]} for u in self.users.values()]
        def check_pin(c, pin): need(c); return pin == self.pin                                                # the limit counts requests, not aliases
        def check_card(c, number):
            need(c); c["cards"] = c.get("cards", 0) + 1
            if c["cards"] > 1: raise Trouble("Only one card can be checked per request")
            return number == self.pin * 4
        q = lambda **f: {("Query", k): v for k, v in f.items()}
        full = Schema(types, {**q(me=lambda c: c["who"], campaigns=campaigns, events=events, campaign=campaign, donation=donation, payout=payout, supporters=supporters, volunteers=volunteers), ("Mutation", "checkPin"): check_pin, ("Mutation", "checkCard"): check_card})
        small = {"Query": {"campaign": types["Query"]["campaign"], "version": ("String!", {})}, "Campaign": types["Campaign"]}
        return full, Schema(small, q(campaign=campaign, version=lambda c: "2026.11"), introspection=False)

    def graphql(self, r, schema):
        if r.method == "GET" and not r.query.get("query"): return data({"errors": [{"message": "Must provide query string."}]}, 400)
        batch = r.json if r.method == "POST" else {"query": r.query["query"], "variables": json.loads(r.query.get("variables") or "{}")}
        if isinstance(batch, list): return data({"errors": [{"message": "Batched requests are not supported."}]}, 400)
        if not isinstance(batch, dict) or not batch.get("query"): return data({"errors": [{"message": "Must provide query string."}]}, 400)
        if r.method == "GET" and "mutation" in batch["query"]: return data({"errors": [{"message": "Mutations need POST."}]}, 405)
        out = schema.run(batch["query"], batch.get("variables"), {"who": r.who}, batch.get("operationName")); return data(out, 200 if "data" in out else 400)

    # ------------------------------------------------------------ pages
    def page(self, r, title, body, status=200, headers=(), base=""):
        nav = '<a href="/">Solidar</a> <a href="/campaigns">Campaigns</a> <a href="/blog">Blog</a> <a href="/press">Press</a> <a href="/about">About</a> ' + ('<a href="/wallet">Wallet</a> <a href="/shop">Shop</a>' if r.who else '<a href="/login">Sign in</a>')
        canonical = f'<link rel="canonical" href="{E(base)}{E(r.raw_path)}"><script src="{E(base)}/js/site.js"></script>' if base else '<script src="/js/site.js"></script>'
        return Reply(f"<!doctype html><html><head><title>{E(title)} | Solidar</title>{canonical}</head><body><nav>{nav}</nav><article><h1>{E(title)}</h1>{body}</article></body></html>".encode("utf-8", "replace"), status, headers=list(headers))

    def form(self, r, action, **fields):
        fields = {"form": self.sessions[r.cookies["sol"]]["form"], **fields}; kinds = {"form": "hidden", "price": "hidden"}
        return f'<form method="POST" action="{action}">' + "".join(f'<input type="{kinds.get(k, "text")}" name="{k}" value="{E(str(v))}">' for k, v in fields.items()) + "<button>OK</button></form>"

    def __call__(self, r: Request) -> Reply:
        s = self.sessions.get(r.cookies.get("sol")); r.who = self.users[s["user"]] if s else None
        match r.parts:
            case ["graphql"]: return self.graphql(r, self.schema)
            case ["partner", "graphql"]: return self.graphql(r, self.partner)
            case ["api", *rest]: return self.api(r, rest)
            case ["oauth" | "sso" as what, "authorize"]: return self.authorize(r, what)
            case ["wallet" | "shop", *_] | ["campaigns", _, "image" | "document"]: return self.signed(r, s)
        if r.method not in ("GET", "POST"): return data({"error": "method not allowed"}, 405)
        return self.site(r)

    def site(self, r):
        q = r.query
        match (r.method, *r.parts):
            case ("GET", ""): return self.page(r, "Give well", "<p>Five campaigns are open.</p><a href='/events?town=Kiel'>Events</a> <a href='/faq?topic=tax'>FAQ</a> <a href='/stats'>Numbers</a> <a href='/newsletter'>Newsletter</a> <a href='/donate?amount=20'>Donate</a> <a href='/team/1'>Team</a> <a href='/downloads?doc=statutes'>Downloads</a>")
            case ("GET", "js", "site.js"): return text("""(function(){function g(query,variables){return fetch('/graphql',{method:'POST',credentials:'include',headers:{'Content-Type':'application/json'},body:JSON.stringify({query:query,variables:variables})}).then(r=>r.json())}
window.solidar={campaigns:s=>g('query($s:String){campaigns(search:$s){id title goal}}',{s:s}),events:s=>g('query($s:String){events(search:$s){id title}}',{s:s}),me:()=>g('{me{id name}}'),
session:()=>fetch('/api/session',{credentials:'include'}),balance:()=>fetch('/api/balance',{credentials:'include'}),statements:u=>fetch('/api/statements?user='+u),receipts:u=>fetch('/api/receipts?user='+u),
preview:u=>fetch('/api/preview?url='+encodeURIComponent(u)),oembed:u=>fetch('/api/oembed?url='+encodeURIComponent(u)),badge:c=>fetch('/api/badges?code='+c),sticker:c=>fetch('/api/stickers?code='+c)}})();""", kind="application/javascript")
            case ("GET", "press" | "about" as what):                 # both are cached for 20 seconds by path and query
                key = r.target; hit = self.cache.get(key)
                if hit and hit[0] > time.time(): return Reply(hit[1].body, 200, headers=[("Cache-Control", "public, max-age=20"), ("X-Cache", "HIT"), ("Age", str(int(20 - hit[0] + time.time())))])
                host = r.headers.get("x-forwarded-host") if what == "press" else None
                who, r.who = r.who, None; fresh = self.page(r, what.capitalize(), "<p>Write to us for pictures.</p>", base=f"http://{host}" if host else r.origin); r.who = who
                self.cache[key] = (time.time() + 20, fresh); fresh.headers = [("Cache-Control", "public, max-age=20"), ("X-Cache", "MISS")]; return fresh
            case ("GET", "robots.txt"): return text("User-agent: *\nDisallow: /wallet\nSitemap: /sitemap.xml\n")
            case ("GET", "sitemap.xml"): return text("<urlset>" + "".join(f"<url><loc>{r.origin}/{p}</loc></url>" for p in ("campaigns", "blog", "press", "about")) + "</urlset>", kind="application/xml")
            case ("GET", "feed.xml"): return text("<rss><channel>" + "".join(f"<item><title>{E(p)}</title></item>" for p in POSTS) + "</channel></rss>", kind="application/rss+xml")
            case ("GET", "campaigns"): return self.page(r, "Campaigns", "".join(f'<p><a href="/campaigns/{c[0]}">{c[1]}</a></p>' for c in self.campaigns))
            case ("GET", "campaigns", i) if i in "12345" and i:
                c = self.campaigns[int(i) - 1]; up = ""
                if r.who: up = "".join(f'<form method="POST" enctype="multipart/form-data" action="/campaigns/{i}/{k}"><input type="hidden" name="form" value="{self.sessions[r.cookies["sol"]]["form"]}"><input type="file" name="file"><button>Add {k}</button></form>' for k in ("image", "document"))
                return self.page(r, c[1], f"<p>Goal: {c[3]} EUR</p>{up}")
            case ("GET", "blog"): return self.page(r, "Blog", "".join(f'<p><a href="/blog/{p}">{p}</a></p>' for p in POSTS))
            case ("GET", "blog", p) if p in POSTS: return self.page(r, p.replace("-", " "), f"<p>{POSTS[p]}</p>")
            case ("GET", "events"): t = q.get("town", ""); return self.page(r, "Events", f"<p>{len(re.findall(r'[a-z]+', t.lower()))} events near {E(t)}</p>")
            case ("GET", "faq"): return self.page(r, "Questions", {"tax": "<p>You get a receipt in January.</p>", "card": "<p>We take all cards.</p>"}.get(q.get("topic"), "<p>Pick a topic.</p>"))
            case ("GET", "stats"): return self.page(r, "Numbers", f"<p>{random.randrange(10 ** 6)} EUR so far, {random.randrange(50)} people are here. <!-- {secrets.token_hex(12)} --></p>")
            case ("GET", "newsletter"): return self.page(r, "Newsletter", '<form method="POST" action="/newsletter"><input name="email" value="you@kranzberg-foto.de"><button>Subscribe</button></form>')
            case ("POST", "newsletter"): ok = re.fullmatch(r"[\w.+-]+@[\w-]+(\.[\w-]+)+", r.fields.get("email", "")); return self.page(r, "Newsletter", "<p>Please confirm the mail we sent.</p>" if ok else "<p>This is not a mail address.</p>", 200 if ok else 422)
            case ("GET", "donate"): a = q.get("amount", ""); return self.page(r, "Donate", f"<p>You give {min(int(a[:6]), 50000) if a.isdecimal() else 20} EUR. Thank you.</p>")
            case ("GET", "team", i) if i in "123" and i: return self.page(r, "Team", f"<p>Person {i}</p>")
            case ("GET", "downloads"): d = {"statutes": "Statutes of the association", "accounts": "Accounts 2026"}.get(q.get("doc")); return text(d) if d else self.page(r, "Downloads", "<p>There is no such document.</p>", 404)
            case ("GET", "login"): return self.page(r, "Sign in", '<form method="POST" action="/login"><input name="email"><input type="password" name="password"><button>Sign in</button></form>')
            case ("POST", "login"):
                for u in self.users.values():
                    if u["email"] == r.fields.get("email") and u["password"] == r.fields.get("password"): return see("/wallet", headers=[("Set-Cookie", f"sol={self.sign_in(u)}; Path=/; HttpOnly; Secure; SameSite=None")])
                return self.page(r, "Sign in", "<p>That did not work.</p>", 401)
            case ("GET", "media", name) if name in self.uploads:
                kind, blob = self.uploads[name]; return Reply(blob, 200, kind)
            case ("GET", "files", name) if name in self.uploads: return Reply(self.uploads[name][1], 200, "application/octet-stream", [("Content-Disposition", "attachment"), ("X-Content-Type-Options", "nosniff")])
        return self.page(r, "Not found", "<p>Nothing here.</p>", 404)

    def authorize(self, r, what):
        q = r.query; home = f"{r.origin}/partners/callback"; to = q.get("redirect_uri", "")
        if q.get("client_id") != self.client or q.get("response_type") != "code": return self.page(r, "Error", "<p>invalid_request</p>", 400)
        known = to.startswith(r.origin.rsplit(":", 1)[0]) if what == "oauth" else to == home        # a prefix of a URL is not a host
        if not known: return self.page(r, "Error", "<p>redirect_uri does not match.</p>", 400)
        if not r.who: return see("/login")
        state = re.sub(r"[^\w-]", "", q.get("state", ""))
        return see(f"{to}{'&' if '?' in to else '?'}code={secrets.token_urlsafe(18)}&state={state}")

    def api(self, r, rest):
        me, q, origin = r.who, r.query, r.headers.get("origin", "")
        if r.method == "OPTIONS": return Reply(b"", 204)
        if r.method != "GET": return data({"error": "method not allowed"}, 405)
        match rest:
            case ["ticker.js"]:
                name = q.get("callback", "cb"); return text(f"/**/{name}({json.dumps({'open': 5})})", kind="application/javascript") if re.fullmatch(r"[\w.]{1,40}", name) else text("", 400)
            case ["version"]: return data({"version": "4.2", "built": "2026-11-30"})
            case ["towns"]: return data([t for t in ("Kiel", "Jena", "Bonn") if t.lower().startswith(q.get("q", "").lower()[:20])])
            case ["random"]: return data({"n": random.random()})
        if not me: return data({"error": "sign in first"}, 401)
        pub = {"id": me["id"], "name": me["name"], "email": me["email"]}
        match rest:
            case ["session"]: return data(pub, headers=[("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true"), ("Vary", "Origin")] if origin else [])
            case ["balance"]: return data({"cents": self.balance[me["id"]], "email": me["email"]}, headers=[("Vary", "Origin"), *([("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true")] if origin == "https://app.solidar-spenden.de" else [])])
            case ["me.js"]: name = re.sub(r"[^\w.]", "", q.get("callback", "cb")); return text(f"/**/{name}({json.dumps(pub)})", kind="application/javascript")     # personal data as a script
            case ["statements" | "receipts" as what]:
                who = int(q["user"][:12]) if q.get("user", "").isdecimal() else me["id"]
                if who not in self.users or what == "receipts" and who != me["id"]: return data({"error": "forbidden"}, 403)
                return data({"user": who, "email": self.users[who]["email"], "rows": [{"id": d["id"], "amount": d["amount"]} for d in self.donations.values() if d["donor"] == who]})
            case ["preview"]:
                try: status, body = self.out.fetch(q.get("url", ""))
                except (OSError, ValueError) as e: return data({"error": str(e)}, 502)
                t = re.search(r"<title>(.*?)</title>", body, re.S); return data({"status": status, "title": t[1] if t else None, "excerpt": re.sub(r"<[^>]+>", " ", body)[:300]})
            case ["oembed"]:
                try: ok = urlsplit(q.get("url", "")).hostname in ("video.solidar-spenden.de",)
                except ValueError: ok = False
                return data({"type": "video", "title": "Mopti"}) if ok else data({"error": "provider not supported"}, 422)
            case ["badges" | "stickers" as what]:
                code = q.get("code", "")
                try: self.db.ask(f"SELECT name FROM badges WHERE code = '{code}'") if what == "badges" else self.db.ask("SELECT name FROM badges WHERE code = ?", code)
                except Exception: pass
                return data({"ok": True})                              # the answer never depends on the query
        return data({"error": "not found"}, 404)

    def signed(self, r, session):
        if not r.who: return see("/login")
        me, f = r.who, r.fields
        if r.method == "POST" and not secrets.compare_digest(str(f.get("form", r.headers.get("x-form", ""))).encode(), session["form"].encode()): return self.page(r, "Error", "<p>Form token missing.</p>", 403)
        whole = lambda k: int(f[k]) if re.fullmatch(r"-?\d{1,7}", str(f.get(k, ""))) else None
        match (r.method, *r.parts):
            case ("GET", "wallet"):
                v = self.vouchers[me["id"]]
                return self.page(r, "Wallet", f"<p id=balance>{self.balance[me['id']] / 100:.2f} EUR</p>" + self.form(r, "/wallet/redeem", code=v["redeem"]) + self.form(r, "/wallet/gift", code=v["gift"]) + self.form(r, "/wallet/transfer", to=self.others[0]["id"], cents=100)
                                 + self.form(r, "/wallet/donate", campaign=1, cents=100) + f'<a href="/api/statements?user={me["id"]}">Statements</a> <a href="/api/receipts?user={me["id"]}">Receipts</a> <a href="/api/session">Session</a> <a href="/api/balance">Balance</a> <a href="/api/me.js?callback=show">Widget</a>')
            case ("POST", "wallet", "redeem"):                         # looks first, writes later
                code = f.get("code", "")
                if code != self.vouchers[me["id"]]["redeem"] or code in self.spent: return self.page(r, "Voucher", "<p>This voucher is not valid any more.</p>", 409)
                time.sleep(.06); self.spent.add(code); self.balance[me["id"]] += 2500; return self.page(r, "Voucher", "<p>25.00 EUR were added.</p>")
            case ("POST", "wallet", "gift"):
                code = f.get("code", "")
                with self.lock:
                    if code != self.vouchers[me["id"]]["gift"] or code in self.spent: return self.page(r, "Gift card", "<p>This card is not valid any more.</p>", 409)
                    self.spent.add(code); time.sleep(.06); self.balance[me["id"]] += 2500
                return self.page(r, "Gift card", "<p>25.00 EUR were added.</p>")
            case ("POST", "wallet", "transfer" | "donate" as what):
                n = whole("cents"); to = whole("to")
                if n is None or what == "donate" and n <= 0 or n > self.balance[me["id"]]: return self.page(r, "Payment", "<p>This amount is not possible.</p>", 422)
                with self.lock:
                    self.balance[me["id"]] -= n                       # a negative amount is a gift to yourself
                    if to in self.balance: self.balance[to] += n
                return self.page(r, "Payment", f"<p>Sent {n / 100:.2f} EUR. You have {self.balance[me['id']] / 100:.2f} EUR.</p>")
            case ("GET", "shop"): return self.page(r, "Shop", "<p>Scarf, 24.00 EUR</p>" + self.form(r, "/shop/order", sku="scarf", qty=1, price="24.00") + self.form(r, "/shop/preorder", sku="scarf", qty=1, price="24.00"))
            case ("POST", "shop", "order" | "preorder" as what):
                qty = whole("qty") or 0
                try: price = float(f.get("price", 24)) if what == "order" else 24.0
                except ValueError: price = 24.0
                if f.get("sku") != "scarf" or not 0 < qty < 100: return self.page(r, "Order", "<p>Please choose an article.</p>", 422)
                return self.page(r, "Order", f"<p>{qty} x scarf, total {qty * price:.2f} EUR. We ship tomorrow.</p>")
            case ("POST", "campaigns", i, "image" | "document" as what) if "file" in r.files:
                name, kind, blob = r.files["file"]; end = name.rsplit(".", 1)[-1].lower() if "." in name else "bin"
                if what == "document" and end not in ("pdf", "txt"): return self.page(r, "Upload", "<p>Only PDF and text.</p>", 415)
                stored = f"{secrets.token_hex(8)}.{re.sub(r'[^a-z0-9]', '', end)[:5]}"; self.uploads[stored] = ({"png": "image/png", "jpg": "image/jpeg", "gif": "image/gif", "html": "text/html", "svg": "image/svg+xml"}.get(end, "application/octet-stream"), blob)
                where = f"/{'media' if what == 'image' else 'files'}/{stored}"; return self.page(r, "Upload", f'<p>Stored as <a href="{where}">{where}</a></p>')
        return self.page(r, "Not found", "<p>Nothing here.</p>", 404)
