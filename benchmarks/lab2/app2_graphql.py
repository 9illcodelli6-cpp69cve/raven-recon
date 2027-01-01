"""App 2: GraphQL over POST. Introspection off, suggestions on."""
import difflib, re, secrets, json
from .common import *
USERS = {U_ID[1001]: dict(id=U_ID[1001], email=MAIL["alice"], pw=PW["alice"], name="Alice", bio="Hi", role="CUSTOMER"), U_ID[1002]: dict(id=U_ID[1002], email=MAIL["bob"], pw=PW["bob"], name="Bob", bio="Yo", role="CUSTOMER")}
ORDERS = {str(N[5001]): dict(id=str(N[5001]), owner=U_ID[1001], total=129.5, status="SHIPPED", shippingAddress="Lindenweg 4, Bonn", customerEmail=MAIL["alice"]), str(N[5002]): dict(id=str(N[5002]), owner=U_ID[1002], total=17.0, status="OPEN", shippingAddress="12 Mill Lane, Leeds", customerEmail=MAIL["bob"])}
INVOICES = {str(N[9001]): dict(id=str(N[9001]), owner=U_ID[1001], amount=129.5, vatId="DE811"), str(N[9002]): dict(id=str(N[9002]), owner=U_ID[1002], amount=17.0, vatId="GB22")}
PRODUCTS = {str(i): dict(id=str(i), title="Lamp %d" % i, price=10.0 + i) for i in range(1, 6)}
# type -> field -> (type, {arg: type})
S = {"Query": {"me": ("User", {}), "order": ("Order", {"id": "ID!"}), "invoice": ("Invoice", {"id": "ID!"}), "myOrders": ("[Order]", {}), "product": ("Product", {"id": "ID!"}), "products": ("[Product]", {"first": "Int"}),
               "recentCustomers": ("[User]", {"limit": "Int"}), "customers": ("[User]", {"limit": "Int"})},
     "Mutation": {"login": ("AuthPayload", {"email": "String!", "password": "String!"}), "updateProfile": ("User", {"name": "String", "bio": "String"}), "redeemCode": ("Boolean", {"code": "String!"})},
     "User": {"id": ("ID", {}), "name": ("String", {}), "email": ("String", {}), "bio": ("String", {}), "orders": ("[Order]", {})},
     "Order": {"id": ("ID", {}), "total": ("Float", {}), "status": ("String", {}), "shippingAddress": ("String", {}), "customerEmail": ("String", {})},
     "Invoice": {"id": ("ID", {}), "amount": ("Float", {}), "vatId": ("String", {})}, "Product": {"id": ("ID", {}), "title": ("String", {}), "price": ("Float", {})},
     "AuthPayload": {"token": ("String", {}), "user": ("User", {})}}
class GErr(Exception): pass
TOK = re.compile(r'\s+|,|#[^\n]*|(\.\.\.|[!$():=@\[\]{}|&])|("""[\s\S]*?"""|"(?:\\.|[^"\\\n])*")|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)|([_A-Za-z]\w*)')
def lex(s):
    out, i = [], 0
    while i < len(s):
        m = TOK.match(s, i)
        if not m: raise GErr('Syntax Error: Unexpected character: "%s".' % s[i])
        i = m.end()
        for k, n in ((1, "p"), (2, "s"), (3, "n"), (4, "w")):
            if m.group(k) is not None: out.append((n, m.group(k)))
    return out + [("e", "<EOF>")]
class P:
    def __init__(s, t): s.t = lex(t); s.i = 0
    def pk(s): return s.t[s.i][1]
    def nx(s): x = s.t[s.i]; s.i = min(s.i + 1, len(s.t) - 1); return x
    def ex(s, v):
        x = s.nx()
        if x[1] != v: raise GErr('Syntax Error: Expected "%s", found %s.' % (v, x[1] if x[0] != "e" else "<EOF>"))
    def name(s):
        x = s.nx()
        if x[0] != "w": raise GErr('Syntax Error: Expected Name, found %s.' % x[1])
        return x[1]
    def doc(s):
        ops, fr = [], {}
        while s.t[s.i][0] != "e":
            if s.pk() == "{": ops.append(("query", None, {}, s.sel()))
            else:
                k = s.name()
                if k == "fragment": n = s.name(); s.ex("on"); ty = s.name(); fr[n] = (ty, s.sel())
                elif k in ("query", "mutation", "subscription"):
                    n = s.name() if s.t[s.i][0] == "w" else None; dv = {}
                    if s.pk() == "(":
                        s.nx()
                        while s.pk() != ")":
                            s.ex("$"); v = s.name(); s.ex(":"); s.typ(); dv[v] = None
                            if s.pk() == "=": s.nx(); dv[v] = s.val({})
                        s.nx()
                    s.dirs(); ops.append((k, n, dv, s.sel()))
                else: raise GErr('Syntax Error: Unexpected Name "%s".' % k)
        if not ops: raise GErr("Syntax Error: Unexpected <EOF>.")
        return ops, fr
    def typ(s):
        if s.pk() == "[": s.nx(); s.typ(); s.ex("]")
        else: s.name()
        if s.pk() == "!": s.nx()
    def dirs(s):
        while s.pk() == "@":
            s.nx(); s.name()
            if s.pk() == "(": s.args()
    def args(s):
        a = {}; s.ex("(")
        while s.pk() != ")": n = s.name(); s.ex(":"); a[n] = s.raw()
        s.nx(); return a
    def raw(s):
        k, v = s.nx()
        if v == "$": return ("var", s.name())
        if k == "s": return ("lit", v[3:-3] if v.startswith('"""') else json.loads(v))
        if k == "n": return ("lit", float(v) if "." in v else int(v))
        if k == "w": return ("lit", {"true": True, "false": False, "null": None}.get(v, v))
        if v == "[":
            l = []
            while s.pk() != "]": l.append(s.raw())
            s.nx(); return ("list", l)
        if v == "{":
            d = {}
            while s.pk() != "}": n = s.name(); s.ex(":"); d[n] = s.raw()
            s.nx(); return ("obj", d)
        raise GErr("Syntax Error: Unexpected %s." % v)
    def val(s, _): return s.raw()[1]
    def sel(s):
        s.ex("{"); out = []
        while s.pk() != "}":
            if s.t[s.i][0] == "e": raise GErr("Syntax Error: Expected Name, found <EOF>.")
            if s.pk() == "...":
                s.nx()
                if s.pk() == "on": s.nx(); t = s.name(); s.dirs(); out.append(("inline", s.sel(), t))
                elif s.pk() in ("{", "@"): s.dirs(); out.append(("inline", s.sel(), None))
                else: out.append(("spread", s.name())); s.dirs()
                continue
            n = s.name(); al = n
            if s.pk() == ":": s.nx(); n = s.name()
            a = s.args() if s.pk() == "(" else {}
            s.dirs(); sub = s.sel() if s.pk() == "{" else None
            out.append(("field", al, n, a, sub))
        if not out: raise GErr("Syntax Error: Expected Name, found }.")
        s.nx(); return out
def base(t): return t.strip("[]!")
class G(App):
    def setup(s):
        s.route("GET", "/", lambda q: html('<html><title>Lumen shop</title><div id=app></div><script src="/bundle.js"></script>'))
        s.route("GET", "/bundle.js", lambda q: (200, 'const E="/graphql";const q=(query,variables)=>fetch(E,{method:"POST",headers:{"content-type":"application/json",authorization:"Bearer "+localStorage.t},body:JSON.stringify({query,variables})});const ME=`query Me{me{id name email}}`;const ORDER=`query Order($id:ID!){order(id:$id){id total status shippingAddress}}`;const INV=`query Inv($id:ID!){invoice(id:$id){id amount}}`;const PRODS=`query Products{products(first:5){id title price}}`;const LOGIN=`mutation Login($email:String!,$password:String!){login(email:$email,password:$password){token}}`;q(PRODS);', {"Content-Type": "application/javascript"}))
        s.route("POST", "/graphql", s.gql)
    def whoami(s, q):
        a = q.headers.get("Authorization", ""); return USERS.get(s.sessions.get(a[7:])) if a.startswith("Bearer ") else None
    def gql(s, q):
        if q.ct != "application/json": return j({"errors": [{"message": "Unsupported content type"}]}, 415)
        if isinstance(q.json, list): return j({"errors": [{"message": "Batching is not enabled"}]}, 400)
        if not isinstance(q.json, dict) or not isinstance(q.json.get("query"), str): return j({"errors": [{"message": "Must provide query string."}]}, 400)
        try: ops, fr = P(q.json["query"]).doc()
        except GErr as e: return j({"errors": [{"message": str(e), "extensions": {"code": "GRAPHQL_PARSE_FAILED"}}]}, 400)
        on = q.json.get("operationName"); op = next((o for o in ops if on is None or o[1] == on), None)
        if not op: return j({"errors": [{"message": 'Unknown operation named "%s".' % on}]}, 400)
        root = {"query": "Query", "mutation": "Mutation"}.get(op[0])
        if not root: return j({"errors": [{"message": "Schema is not configured to execute subscription operation."}]}, 400)
        errs = []; s.validate(root, op[3], fr, errs)
        if errs: return j({"errors": [{"message": e, "extensions": {"code": "GRAPHQL_VALIDATION_FAILED"}} for e in errs]}, 400)
        va = dict(op[2]); va.update(q.json.get("variables") or {}); errs = []
        data = s.run(q, root, None, op[3], fr, va, errs, [])
        out = {"data": data}
        if errs: out["errors"] = errs
        return j(out)
    def validate(s, ty, sel, fr, errs):
        for f in sel:
            if f[0] == "inline":
                t = f[2] or ty
                if t not in S: errs.append('Unknown type "%s".' % t); continue
                if t != ty: errs.append('Fragment cannot be spread here as objects of type "%s" can never be of type "%s".' % (ty, t))
                s.validate(t, f[1], fr, errs); continue
            if f[0] == "spread":
                if f[1] not in fr: errs.append('Unknown fragment "%s".' % f[1])
                else: s.validate(fr[f[1]][0], fr[f[1]][1], fr, errs)
                continue
            _, al, n, a, sub = f
            if n == "__typename": continue
            if n in ("__schema", "__type"): errs.append("GraphQL introspection is not allowed, but the query contained __schema or __type"); continue
            if n not in S[ty]:
                m = difflib.get_close_matches(n, S[ty], 5, 0.5); h = ""
                if m: h = " Did you mean %s?" % (('"%s"' % m[0]) if len(m) == 1 else ", ".join('"%s"' % x for x in m[:-1]) + (", or " if len(m) > 2 else " or ") + '"%s"' % m[-1])
                errs.append('Cannot query field "%s" on type "%s".%s' % (n, ty, h)); continue
            ft, ar = S[ty][n]
            for k in a:
                if k not in ar:
                    m = difflib.get_close_matches(k, ar, 3, 0.5); errs.append('Unknown argument "%s" on field "%s.%s".%s' % (k, ty, n, ' Did you mean "%s"?' % m[0] if m else ""))
            for k, t in ar.items():
                if t.endswith("!") and k not in a: errs.append('Field "%s" argument "%s" of type "%s" is required, but it was not provided.' % (n, k, t))
            if base(ft) in S:
                if sub is None: errs.append('Field "%s" of type "%s" must have a selection of subfields. Did you mean "%s { ... }"?' % (n, ft, n))
                else: s.validate(base(ft), sub, fr, errs)
            elif sub is not None: errs.append('Field "%s" must not have a selection since type "%s" has no subfields.' % (n, ft))
    def run(s, q, ty, obj, sel, fr, va, errs, path):
        out = {}
        for f in sel:
            if f[0] == "inline": out.update(s.run(q, ty, obj, f[1], fr, va, errs, path)); continue
            if f[0] == "spread": out.update(s.run(q, ty, obj, fr[f[1]][1], fr, va, errs, path)); continue
            _, al, n, a, sub = f
            if n == "__typename": out[al] = ty; continue
            args = {k: (va.get(v[1]) if v[0] == "var" else v[1]) for k, v in a.items()}
            try: v = s.resolve(q, ty, obj, n, args)
            except GErr as e: errs.append({"message": str(e), "path": path + [al], "extensions": {"code": "FORBIDDEN" if q.user else "UNAUTHENTICATED"}}); out[al] = None; continue
            bt = base(S[ty][n][0])
            if bt in S and v is not None: v = [s.run(q, bt, x, sub, fr, va, errs, path + [al, i]) for i, x in enumerate(v)] if isinstance(v, list) else s.run(q, bt, v, sub, fr, va, errs, path + [al])
            out[al] = v
        return out
    def need(s, q):
        if not q.user: raise GErr("Not authenticated")
        return q.user
    def resolve(s, q, ty, o, n, a):
        if ty == "User" and n == "orders":
            if s.need(q)["id"] != o["id"]: raise GErr("Not authorized")
            return [x for x in ORDERS.values() if x["owner"] == o["id"]]
        if ty not in ("Query", "Mutation"): return o.get(n)
        if n == "me": return s.need(q)
        if n == "order": s.need(q); return ORDERS.get(str(a.get("id")))          # V1 no owner check
        if n == "invoice":
            u = s.need(q); x = INVOICES.get(str(a.get("id")))
            if x and x["owner"] != u["id"]: raise GErr("Not authorized")
            return x
        if n == "myOrders": u = s.need(q); return [x for x in ORDERS.values() if x["owner"] == u["id"]]
        if n == "product": return PRODUCTS.get(str(a.get("id")))
        if n == "products": return list(PRODUCTS.values())[:a.get("first") or 5]
        if n == "recentCustomers": return list(USERS.values())                        # V4 anonymous personal data
        if n == "customers":
            if s.need(q)["role"] != "ADMIN": raise GErr("Not authorized")
            return list(USERS.values())
        if n == "login":                                                               # V2 aliases: unlimited tries in one request
            for u in USERS.values():
                if u["email"] == a.get("email") and u["pw"] == a.get("password"): t = secrets.token_urlsafe(24); s.sessions[t] = u["id"]; return {"token": t, "user": u}
            raise GErr("Invalid credentials")
        if n == "updateProfile": u = s.need(q); u.update({k: str(v) for k, v in a.items() if v is not None}); return u
        if n == "redeemCode": s.need(q); return False
