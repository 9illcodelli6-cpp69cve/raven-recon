"""App 3: server-rendered shop."""
import secrets, time
from html import escape as E
from .common import *
class Shop(App):
    def setup(s):
        s.U = {N[11]: dict(id=N[11], email=MAIL["alice"], pw=PW["alice"], display_name="Alice", bio="", phone="", city="Bonn", street="Lindenweg 4", role="customer", news="no"),
               N[12]: dict(id=N[12], email=MAIL["bob"], pw=PW["bob"], display_name="Bob", bio="", phone="", city="Leeds", street="Mill Lane 12", role="customer", news="no")}
        s.P = {1: ("Desk lamp", 40.0), 2: ("Oak shelf", 120.0), 3: ("Wool rug", 310.0)}
        s.rev = {1: [("Mia", "Nice light")], 2: [], 3: []}; s.q = {1: [], 2: [], 3: []}
        s.orders = {N[9001]: dict(id=N[9001], uid=N[11], item="Oak shelf", total=120.0), N[9002]: dict(id=N[9002], uid=N[12], item="Wool rug", total=310.0)}
        s.rets = {N[6001]: dict(id=N[6001], uid=N[11], item="Desk lamp"), N[6002]: dict(id=N[6002], uid=N[12], item="Oak shelf")}
        s.cart = {}; s.credit = {}; s.used = set(); s.gused = set(); s.tokens = {}; s.mail = []
        r = s.route; A = s.auth
        r("GET", "/", s.home); r("GET", "/login", s.lform); r("POST", "/login", s.login); r("GET", "/logout", s.logout)
        r("GET", "/search", lambda q: s.page(q, "Search", "<form action=/search><input name=q value=\"%s\"></form><p>No hits for %s</p>" % (E(q.query.get("q", "")), E(q.query.get("q", "")))))
        r("GET", r"/product/(\d+)", s.product); r("POST", r"/product/(\d+)/review", A(s.review)); r("POST", r"/product/(\d+)/question", A(s.question))
        r("GET", "/account", A(s.account)); r("POST", "/account/profile", A(s.profile)); r("POST", "/account/address", A(s.address))
        r("GET", "/api/account", A(lambda q: j(s.pub(q.user)))); r("PUT", "/api/account", A(s.api_account)); r("PUT", "/api/settings", A(s.api_settings))
        r("GET", "/cart", A(s.cartv)); r("POST", "/cart/add", A(s.add)); r("POST", "/cart/add-bundle", A(s.addb)); r("POST", "/cart/coupon", A(s.coupon)); r("POST", "/cart/giftcard", A(s.gift))
        r("GET", r"/orders/(\d+)", A(s.order)); r("GET", r"/returns/(\d+)", A(s.ret)); r("GET", "/orders", A(s.olist))
        r("GET", "/forgot", lambda q: s.page(q, "Reset password", "<form method=post action=/forgot><input name=email><button>Send</button></form>"))
        r("POST", "/forgot", s.forgot); r("POST", "/api/password/forgot", s.apiforgot); r("POST", "/api/newsletter", lambda q: j({"ok": True, "message": "Check your inbox"}))
        r("GET", "/share", s.share); r("GET", "/invite", lambda q: s.page(q, "Invite", "<input readonly value=\"https://shop.lamphaus-light.io/i/abc\">"))
    def whoami(s, q):
        x = s.sessions.get(q.cookies.get("sid")); return x and s.U.get(x["uid"])
    def tok(s, q): x = s.sessions.get(q.cookies.get("sid")); return x["csrf"] if x else ""
    def auth(s, fn):
        def f(q, *a):
            if not q.user: return redirect("/login?next=" + q.path) if not q.path.startswith("/api") else j({"error": "unauthorized"}, 401)
            if q.method in ("POST", "PUT") and s.tok(q) not in (q.form.get("csrf"), q.headers.get("X-CSRF-Token")): return s.page(q, "Error", "Invalid CSRF token", 403)
            return fn(q, *a)
        return f
    def page(s, q, title, body, st=200, h=None):
        nav = '<a href="/">Home</a> <a href="/search?q=lamp">Search</a> ' + ('<a href="/account">Account</a> <a href="/orders">Orders</a> <a href="/cart">Cart</a> <a href="/logout">Log out</a>' if q.user else '<a href="/login">Log in</a> <a href="/forgot">Forgot password</a>')
        return html("<!doctype html><html><head><title>%s | Lamphaus</title></head><body><nav>%s</nav><h1>%s</h1>%s<footer>%s</footer></body></html>" % (title, nav, title, body, time.strftime("%H:%M:%S")), st, h)
    def cs(s, q): return '<input type=hidden name=csrf value="%s">' % s.tok(q)
    def home(s, q): return s.page(q, "Lamphaus", "".join('<li><a href="/product/%d">%s</a> %.2f' % (i, n, p) for i, (n, p) in s.P.items()) + '<a href="/invite">Invite</a>')
    def lform(s, q):
        pre = secrets.token_hex(12); nx = q.query.get("next", "/account"); nx = nx if nx.startswith("/") and not nx.startswith(("//", "/\\")) else "/account"
        return s.page(q, "Log in", '<form method=post action=/login><input type=hidden name=csrf value="%s"><input type=hidden name=next value="%s"><input name=email><input type=password name=password><button>Log in</button></form>' % (pre, E(nx)), h={"Set-Cookie": "pre=%s; HttpOnly; SameSite=Lax" % pre})
    def login(s, q):
        if not q.form.get("csrf") or q.form["csrf"] != q.cookies.get("pre"): return s.page(q, "Error", "Invalid CSRF token", 403)
        for u in s.U.values():
            if u["email"] == q.form.get("email") and u["pw"] == q.form.get("password"):
                sid = secrets.token_urlsafe(24); s.sessions[sid] = {"uid": u["id"], "csrf": secrets.token_hex(16)}
                nx = q.form.get("next", "/account"); nx = nx if nx.startswith("/") and not nx.startswith(("//", "/\\")) else "/account"
                return redirect(nx, {"Set-Cookie": "sid=%s; HttpOnly; SameSite=Lax; Path=/" % sid})
        return s.page(q, "Log in", "Wrong e-mail or password", 401)
    def logout(s, q): s.sessions.pop(q.cookies.get("sid"), None); return redirect("/")
    def product(s, q, i):
        i = int(i)
        if i not in s.P: return s.page(q, "Not found", "No such product", 404)
        n, p = s.P[i]; b = "<p>%.2f EUR</p><a href=\"/share?product=%d\">Share</a>" % (p, i)
        b += "<h2>Reviews</h2>" + "".join("<div class=review><b>%s</b><p>%s</p></div>" % (E(a), t) for a, t in s.rev[i])      # V1 stored XSS
        b += "<h2>Questions</h2>" + "".join("<div class=question><p>%s</p></div>" % E(t) for a, t in s.q[i])
        if q.user:
            b += '<form method=post action="/product/%d/review">%s<textarea name=text></textarea><select name=stars><option>5</select><button>Review</button></form>' % (i, s.cs(q))
            b += '<form method=post action="/product/%d/question">%s<textarea name=text></textarea><button>Ask</button></form>' % (i, s.cs(q))
            b += '<form method=post action="/cart/add">%s<input type=hidden name=product_id value=%d><input type=hidden name=price value="%.2f"><input name=qty value=1><button>Add</button></form>' % (s.cs(q), i, p)
            b += '<form method=post action="/cart/add-bundle">%s<input type=hidden name=product_id value=%d><input type=hidden name=price value="%.2f"><input name=qty value=1><button>Add bundle</button></form>' % (s.cs(q), i, p)
        return s.page(q, n, b)
    def review(s, q, i): s.rev[int(i)].append((q.user["display_name"], q.form.get("text", ""))); return redirect("/product/" + i)
    def question(s, q, i): s.q[int(i)].append((q.user["display_name"], q.form.get("text", ""))); return redirect("/product/" + i)
    def account(s, q):
        u = q.user
        return s.page(q, "Your account", '<p>%s, role: %s</p><form method=post action=/account/profile>%s<input name=display_name value="%s"><textarea name=bio>%s</textarea><button>Save</button></form><form method=post action=/account/address>%s<input name=street value="%s"><input name=city value="%s"><button>Save</button></form>' % (E(u["email"]), E(u["role"]), s.cs(q), E(u["display_name"]), E(u["bio"]), s.cs(q), E(u["street"]), E(u["city"])))
    def profile(s, q):                                     # V2 mass assignment of role (form)
        for k, v in q.form.items():
            if k in q.user and k not in ("id", "email", "pw"): q.user[k] = v
        return redirect("/account")
    def address(s, q):
        for k in ("street", "city"):
            if k in q.form: q.user[k] = q.form[k]
        return redirect("/account")
    def pub(s, u): return {k: u[k] for k in ("id", "email", "display_name", "phone", "role")}
    def api_account(s, q):                                 # V2b mass assignment of role (JSON)
        for k, v in (q.json or {}).items():
            if k in q.user and k not in ("id", "email", "pw"): q.user[k] = v
        return j(s.pub(q.user))
    def api_settings(s, q):
        for k in ("display_name", "phone"):
            if k in (q.json or {}): q.user[k] = str(q.json[k])
        return j(s.pub(q.user))
    def cartv(s, q):
        c = s.cart.get(q.user["id"], []); t = sum(p * n for _, p, n in c) - s.credit.get(q.user["id"], 0)
        return s.page(q, "Cart", "".join("<tr><td>%s<td>%.2f<td>%d" % (s.P[i][0], p, n) for i, p, n in c) + "<p>Total: %.2f</p>" % t + '<form method=post action=/cart/coupon>%s<input name=code></form><form method=post action=/cart/giftcard>%s<input name=code></form>' % (s.cs(q), s.cs(q)))
    def _add(s, q, trust):
        try: i = int(q.form.get("product_id", "")); n = max(1, int(q.form.get("qty", "1"))); p = float(q.form.get("price", "")) if trust else s.P[i][1]; s.P[i]
        except (ValueError, KeyError): return s.page(q, "Error", "Bad item", 400)
        s.cart.setdefault(q.user["id"], []).append((i, p, n)); return redirect("/cart")
    def add(s, q): return s._add(q, True)                  # V4 price tampering
    def addb(s, q): return s._add(q, False)
    def coupon(s, q):                                      # V3 race: check, slow work, mark
        k = (q.user["id"], q.form.get("code"))
        if k[1] != CODE["coupon"]: return s.page(q, "Coupon", "Unknown code", 400)
        if k in s.used: return s.page(q, "Coupon", "Coupon already used", 409)
        time.sleep(0.04); s.used.add(k); s.credit[k[0]] = s.credit.get(k[0], 0) + 10
        return s.page(q, "Coupon", "Coupon applied")
    def gift(s, q):
        with s.lock:
            k = (q.user["id"], q.form.get("code"))
            if k[1] != CODE["gift"]: return s.page(q, "Gift card", "Unknown code", 400)
            if k in s.gused: return s.page(q, "Gift card", "Gift card already used", 409)
            time.sleep(0.04); s.gused.add(k); return s.page(q, "Gift card", "Gift card applied")
    def olist(s, q): return s.page(q, "Orders", "".join('<a href="/orders/%d">Order %d</a> ' % (o["id"], o["id"]) for o in s.orders.values() if o["uid"] == q.user["id"]) + "".join('<a href="/returns/%d">Return %d</a> ' % (o["id"], o["id"]) for o in s.rets.values() if o["uid"] == q.user["id"]))
    def _o(s, q, tab, i, check, title):
        o = tab.get(int(i))
        if not o or (check and o["uid"] != q.user["id"]): return s.page(q, "Not found", "Not found", 404)
        u = s.U[o["uid"]]; return s.page(q, "%s %s" % (title, i), "<p>%s</p><p>%s, %s, %s</p>" % (o["item"], E(u["email"]), E(u["street"]), E(u["city"])))
    def order(s, q, i): return s._o(q, s.orders, i, False, "Order")    # V7 IDOR in HTML
    def ret(s, q, i): return s._o(q, s.rets, i, True, "Return")
    def _reset(s, q, email):
        t = secrets.token_hex(20); host = q.headers.get("X-Forwarded-Host") or q.headers.get("Host")
        u = next((u for u in s.U.values() if u["email"] == email), None)
        if u: s.tokens[t] = u["id"]; s.mail.append("https://%s/reset?token=%s" % (host, t))   # V6a mail link uses client host
        return t if u else None
    def forgot(s, q): s._reset(q, q.form.get("email")); return s.page(q, "Reset password", "If the address exists, a mail is on its way.")
    def apiforgot(s, q):                                   # V5 token in the answer
        t = s._reset(q, (q.json or {}).get("email")); return j({"ok": True, "message": "Mail sent", "reset_token": t} if t else {"ok": True, "message": "Mail sent"})
    def share(s, q):                                       # V6b page link built from forwarded host
        host = q.headers.get("X-Forwarded-Host") or q.headers.get("Host"); i = q.query.get("product", "1"); i = i if i.isdigit() else "1"
        return s.page(q, "Share", '<a href="https://%s/product/%s">Link</a>' % (E(host), i))
    def fallback(s, q): return s.page(q, "Not found", "We could not find that page.", 404)
