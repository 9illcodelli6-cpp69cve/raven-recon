"""jwt_active: a small API whose token verifier has one switchable flaw, and its fixed twin."""
import base64
import hashlib
import hmac
import json
import secrets
import time

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from raven.active.checks import jwt_active as j
from raven.active.http import Req

from .lab import Lab, run_check

CHECKS = (j.SignatureNotVerified, j.AlgNone, j.WeakSecret, j.KeyConfusion, j.KidPath, j.EmbeddedJwk, j.ExpiredAccepted)
JSON = {"Content-Type": "application/json"}
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PUB = KEY.public_key()
PEM = PUB.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
STRONG = secrets.token_bytes(32)


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def jwk(pub, **extra):
    n = pub.public_numbers()
    return {"kty": "RSA", "n": b64(n.n.to_bytes(256, "big")), "e": b64(n.e.to_bytes(3, "big")), **extra}


def issue(alg="HS256", key=STRONG, header=None, **claims):
    claims = {"sub": "alice", "role": "user", "exp": int(time.time()) + 3600, **claims}
    head = ".".join(b64(json.dumps(x).encode()) for x in ({"alg": alg, "typ": "JWT", **(header or {})}, claims))
    sig = KEY.sign(head.encode(), padding.PKCS1v15(), hashes.SHA256()) if alg == "RS256" else \
        b"" if alg == "none" else hmac.new(key, head.encode(), hashlib.sha256).digest()
    return f"{head}.{b64(sig)}"


def verify(token, flaw, key):
    """Claims, or None. ``flaw`` names the single thing this server gets wrong."""
    try:
        h, p, s = token.split(".")
        header, claims, sig = json.loads(unb64(h)), json.loads(unb64(p)), unb64(s)
    except ValueError:
        return None
    alg, signed = header.get("alg"), f"{h}.{p}".encode()

    def mac(k):
        return hmac.compare_digest(hmac.new(k, signed, hashlib.sha256).digest(), sig)

    def rs(pub):
        try:
            pub.verify(sig, signed, padding.PKCS1v15(), hashes.SHA256())
            return True
        except InvalidSignature:
            return False
    good = False
    if flaw == "decode_only" or (flaw == "strip" and not sig):
        good = True
    elif str(alg).lower() == "none":
        good = flaw == "none" and alg != "none" and not sig      # a blocklist that is case-sensitive
    elif alg == "HS256":
        if flaw == "kid" and str(header.get("kid", "")).endswith("/dev/null"):
            good = mac(b"")
        else:
            good = mac(PEM if flaw == "confusion" else key) if flaw == "confusion" or key else False
    elif alg == "RS256":
        if flaw == "jwk" and "jwk" in header:
            k = header["jwk"]
            pub = rsa.RSAPublicNumbers(*(int.from_bytes(unb64(k[x]), "big") for x in "en")).public_key()
            good = rs(pub)
        else:
            good = rs(PUB)
    if good and flaw != "no_expiry" and claims["exp"] < time.time():
        return None
    return claims if good else None


def api(flaw="", key=STRONG, strict=False, noise=False, cookie=""):
    def me(r):
        token = r.cookies.get(cookie, "") if cookie else r.headers.get("authorization", "").removeprefix("Bearer ")
        claims = verify(token, flaw, key)
        if not claims or (strict and set(claims) - {"sub", "role", "exp"}):
            return 401, JSON, '{"error":"unauthorized"}'
        doc = {"user": claims["sub"], "mail": "alice@lab.test", "plan": "free"}
        if noise:
            doc["rid"], doc["ad"] = secrets.token_hex(16), secrets.token_urlsafe(9)
        return 200, JSON, json.dumps(doc)
    jwks = json.dumps({"keys": [jwk(rsa_other, kid="old"), jwk(PUB, kid="k1")]})
    return Lab({"/me": me, "/.well-known/jwks.json": lambda r: (200, JSON, jwks)})


rsa_other = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()


def scan(lab, token, *, path="/me", via="client", **kw):
    """Findings of all checks sharing one session, as in a real scan."""
    header = {"Authorization": "Bearer " + token}
    with lab.session(headers=header if via == "client" else None, **kw) as s:
        req = Req(lab.url(path), headers=header if via == "request" else ())
        found = [f for c in CHECKS for f in run_check(s, c(), req)]
    for f in found:
        text = json.dumps(f.to_dict())
        assert not any(part and part in text for part in token.split("."))
        assert token not in str(f.request)
    return found


RS = {"alg": "RS256", "header": {"kid": "k1"}}
CASES = [
    ("decode_only", {}, "jwt.signature_not_verified"),
    ("decode_only", RS, "jwt.signature_not_verified"),
    ("strip", {}, "jwt.signature_not_verified"),
    ("none", {}, "jwt.alg_none"),
    ("none", RS, "jwt.alg_none"),
    ("confusion", RS, "jwt.key_confusion"),
    ("kid", {"header": {"kid": "a1"}}, "jwt.kid_path"),
    ("kid", RS, "jwt.kid_path"),
    ("jwk", RS, "jwt.embedded_jwk"),
    ("no_expiry", {"exp": int(time.time()) - 7200}, "jwt.expired_accepted"),
]


@pytest.mark.parametrize("via,noise", [("client", False), ("request", True)])
@pytest.mark.parametrize("flaw,token,expected", CASES)
def test_each_flaw_is_found_alone_and_confirmed(flaw, token, expected, via, noise):
    lab = api(flaw, noise=noise)
    found = scan(lab, issue(**token), via=via)
    assert [(f.check_id, f.confidence) for f in found] == [(expected, "confirmed")]
    assert found[0].param == "Authorization" and found[0].response.status == 200
    assert len(lab.hits) <= 2 + 26


@pytest.mark.parametrize("token", [{}, RS, {"header": {"kid": "a1"}}])
@pytest.mark.parametrize("noise", [False, True])
def test_correct_verifier_is_quiet(token, noise):
    lab = api(noise=noise)
    assert scan(lab, issue(**token)) == [] and len(lab.hits) <= 2 + 26


def test_weak_secret_live_proof_and_offline_only():
    lab = api(key=b"supersecret")
    f, = scan(lab, issue(key=b"supersecret"))
    assert (f.check_id, f.confidence, f.severity) == ("jwt.weak_secret", "confirmed", "critical")
    assert "supersecret" not in json.dumps(f.to_dict())
    lab = api(key=b"supersecret", strict=True)          # refuses tokens with unknown claims
    f, = scan(lab, issue(key=b"supersecret"))
    assert (f.check_id, f.confidence) == ("jwt.weak_secret", "firm")


def test_empty_server_secret_is_not_blamed_on_kid():
    def me(r):
        h, p, s = (r.headers.get("authorization", "").removeprefix("Bearer ") + "...").split(".")[:3]
        ok = s and hmac.compare_digest(b64(hmac.new(b"", f"{h}.{p}".encode(), hashlib.sha256).digest()), s)
        return (200, JSON, '{"user":"alice","plan":"free"}') if ok else (401, JSON, '{"error":"no"}')
    found = scan(Lab({"/me": me}), issue(key=b"", header={"kid": "a1"}))
    assert [f.check_id for f in found] == ["jwt.weak_secret"]


def test_server_that_issues_unsigned_tokens():
    def me(r):
        parts = r.headers.get("authorization", "").removeprefix("Bearer ").split(".")
        try:
            ok = json.loads(unb64(parts[0]))["alg"].lower() == "none"
        except (ValueError, KeyError):
            ok = False
        return (200, JSON, '{"user":"alice","plan":"free"}') if ok else (401, JSON, '{"error":"no"}')
    f, = scan(Lab({"/me": me}), issue("none"))
    assert (f.check_id, f.confidence) == ("jwt.alg_none", "confirmed")


@pytest.mark.parametrize("page,most", [
    (lambda r: (200, JSON, '{"news":[1,2,3]}'), 3),                                       # public
    (lambda r: (200, JSON, json.dumps({"id": secrets.token_urlsafe(8)})), 4),              # all random
    (lambda r: (401, JSON, '{"error":"no"}'), 2),                                         # always refused
    (lambda r: (200, {"Content-Type": "text/plain"}, str(sorted(r.headers.items()))), 4),  # echoes the token
    (lambda r: (200, JSON, '{"error":"token expired"}' if "eyJ" in r.headers.get("authorization", "")
                else '{"message":"please log in"}'), 2),
])
def test_token_without_meaning_stops_at_the_gate(page, most):
    lab = Lab({"/me": page})
    token = issue(exp=int(time.time()) - 7200)
    assert scan(lab, token) == [] and len(lab.hits) <= most


def test_rate_limited_answers_prove_nothing():
    state = {"n": 0}

    def me(r):
        state["n"] += 1
        if state["n"] > 4:
            return 503, JSON, '{"error":"busy"}'
        return (200, JSON, '{"user":"alice"}') if "eyJ" in r.headers.get("authorization", "") else (401, JSON, "{}")
    assert scan(Lab({"/me": me}), issue()) == []


def test_cookie_token_and_other_cookies_stay():
    lab = api("none", cookie="auth")
    with lab.session() as s:
        req = Req(lab.url("/me"), headers={"Cookie": f"theme=dark; auth={issue()}"})
        f, = run_check(s, j.AlgNone(), req)
    assert (f.param, f.point) == ("Cookie", "cookie")
    assert all(h.cookies.get("theme") == "dark" for h in lab.hits)


def test_identity_claims_never_change_and_key_set_is_read_once():
    lab = api("kid")
    scan(lab, issue(**RS))
    for h in lab.hits:
        parts = h.headers.get("authorization", "").removeprefix("Bearer ").split(".")
        if parts[0].startswith("eyJ"):
            claims = json.loads(unb64(parts[1]))
            assert (claims["sub"], claims["role"]) == ("alice", "user")
    assert sum("jwks" in h.path for h in lab.hits) == 1


def test_no_token_writes_and_route_cap():
    lab = Lab({"/r*": api("none").routes["/me"]})
    with lab.session(headers={"Authorization": "Bearer " + issue()}) as s:
        check = j.AlgNone()
        post = Req(lab.url("/r0"), "POST")
        assert list(check.run_request(s, post, s.baseline(post).samples[0])) == [] and len(lab.hits) == 2
        found = [f for i in range(6) for f in run_check(s, check, Req(lab.url(f"/r{i}")))]
    assert len(found) == j.MAX_ROUTES
    lab = api()
    with lab.session() as s:
        assert run_check(s, j.AlgNone(), Req(lab.url("/me"))) == [] and len(lab.hits) == 2


def test_parallel_checks_share_one_gate():
    from concurrent.futures import ThreadPoolExecutor
    lab = api("decode_only")
    with lab.session(headers={"Authorization": "Bearer " + issue()}) as s:
        req = Req(lab.url("/me"))
        base = s.baseline(req).samples[0]
        with ThreadPoolExecutor(7) as pool:
            out = list(pool.map(lambda c: list(c().run_request(s, req, base)), CHECKS))
    assert [f.check_id for fs in out for f in fs] == ["jwt.signature_not_verified"]
    assert len(lab.hits) == 2 + 4 + 2


@pytest.mark.parametrize("gone", [
    '{"ok":false,"code":4011,"data":null}', '{"error":{"code":17}}', '{"message":"Your session has ended"}', '{"code":4011,"data":null}'])
def test_expired_token_refused_with_status_200(gone):
    """Each kind of refusal has its own body, so the expired token looks "different from no token"."""
    def me(r):
        token = r.headers.get("authorization", "").removeprefix("Bearer ")
        if not token:
            return 200, JSON, '{"code":4010,"data":null}'
        try:
            h, p, s = token.split(".")
            good = hmac.compare_digest(b64(hmac.new(STRONG, f"{h}.{p}".encode(), hashlib.sha256).digest()), s)
        except ValueError:
            good = False
        return 200, JSON, gone if good else '{"code":4012,"data":null}'
    assert scan(Lab({"/me": me}), issue(exp=int(time.time()) - 7200)) == []
