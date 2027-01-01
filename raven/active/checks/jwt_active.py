"""Does the server really verify the JWT it is given? (models: jwt_tool, Burp JWT Editor)

Uses only the operator's own token, found in the request or in the client's default headers
(``Authorization``, a cookie, any other header that carries a JWT). Identity claims (``sub``,
``role``, ``email`` ...) are never changed: the proof is that a token with an invalid or forged
signature but the *same* identity gets the same answer as the real one.

How false positives are kept out
--------------------------------
1. Gate (shared by all checks, done once per route): the page must answer 2xx with the token and
   differently both without it and with an undecodable one. Otherwise nothing else is sent.
2. The same token with a damaged signature, and with its signature removed, is tried next. If
   either is accepted the signature is not checked at all and only ``jwt.signature_not_verified``
   reports; every more specific check then stays quiet, because it would "succeed" for that reason.
3. Each forgery has its own control, differing only in the thing under test (a random key, an
   unknown algorithm ...), which must be rejected, and is then repeated.

Cost: gate 4 requests (1 or 2 when the token does not matter), then at most: alg_none 5,
signature 2, weak_secret 3, kid_path 5, expired 2, key_confusion 5 (+5 per origin for the key
set), embedded_jwk 3. Some need an HMAC token and some an RSA one, so a route costs at most 26
(7 to 16 in practice). Only the first ``MAX_ROUTES`` routes per origin and token are tested, and one more in each of
the next ``MAX_AREAS`` folders of the site root: ``/media`` and ``/print`` are often other services behind one
gateway, each with its own code that reads the token.
When a test cannot start (public page, ended session, changing page, no key set ...) the report says why.

Key set: two usual paths, else the ``jwks_uri`` of the discovery document on the tested origin (also below the
token's ``iss`` when that is on the same origin, as Keycloak does). Discovery documents of other origins are not
read; a ``jwks_uri`` elsewhere is read when it is in scope. ``jwt.jwks_private_key`` (once per origin, at most 7
requests) looks at the same set: private or symmetric keys do not belong there.

Limits: the weak-secret test is offline against a short list, not a cracker. ``embedded_jwk`` covers RSA-signed
tokens, ``key_confusion`` RSA, EC and Edwards keys. ``kid_path`` runs only when the token already has a ``kid``.
Findings never contain the token, a found secret or a private key.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field, replace
from typing import Optional
from urllib.parse import urljoin, urlsplit

from ...analyzers.jwt_inspect import DecodedJwt, JwtError, check_hmac_secret, decode_jwt, find_jwts
from ..compare import Baseline
from ..http import Req, Resp
from ..model import Check, CheckInfo, _json_paths
from ..registry import register

MAX_TOKENS = 2          # different JWTs looked at per request
MAX_ROUTES = 3          # routes fully tested per origin and token
MAX_AREAS = 6           # first folders with one route of their own beyond that
MAX_TRIES = 15          # routes on which the gate is tried per origin and token
EXPIRY_LEEWAY = 300
JWKS_PATHS = ("/.well-known/jwks.json", "/jwks.json")
DISCOVERY_PATHS = ("/.well-known/openid-configuration", "/.well-known/oauth-authorization-server")
_HASHES = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
_REFUSED_TEXT = re.compile(
    r"expired|invalid[ _-]{0,2}(?:token|jwt|session)|unauthori[sz]ed|session (?:has )?(?:timed out|ended)|(?:log|sign)[ _-]?in again|"
    r"please (?:log|sign)[ _-]?in|\"(?:ok|success|valid|authenticated)\"\s{0,4}:\s{0,4}false|"
    r"\"(?:errors?|error_?code|exception)\"\s{0,4}:\s{0,4}(?!null|false|0\b|\"\"|\[\s{0,4}\]|\{\s{0,4}\})", re.I)

# Defaults that tutorials, sample projects and .env templates leave behind. Added to the
# placeholder list that jwt_inspect already has.
DEFAULT_SECRETS = (
    "jwt-secret", "JWT_SECRET", "jwtSecretKey", "jwt", "my-secret", "mysecret", "my_secret_key", "mySecretKey",
    "your-secret-key", "your_secret_key", "your_jwt_secret", "your-jwt-secret", "yoursecret", "supersecret",
    "super-secret", "super_secret_key", "secret-key", "secret_key", "SECRET_KEY", "topsecret", "verysecret",
    "secret123", "secret1", "dev", "dev-secret", "development", "local", "default", "example", "sample", "demo",
    "private", "privatekey", "token", "signature", "change-me", "change_me", "changeit", "replace-me", "insecure",
    "123456", "12345678", "1234567890", "qwerty", "password123", "a-string-secret-at-least-256-bits-long",
)

_REFS = ("https://portswigger.net/web-security/jwt", "https://www.rfc-editor.org/rfc/rfc8725")


# ── tokens ───────────────────────────────────────────────────────────────────

def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _segment(obj: dict) -> str:
    return _b64(json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode())


def hs_token(header: dict, payload_segment: str, key: bytes) -> str:
    """Compact token signed with the HMAC algorithm named in ``header``."""
    head = f"{_segment(header)}.{payload_segment}"
    return f"{head}.{_b64(hmac.new(key, head.encode(), _HASHES[header['alg']]).digest())}"


def damaged_signature(segment: str) -> str:
    """Same length, different bytes (not just the unused bits of the last character)."""
    return _b64(bytes(b ^ 0x5A for b in _unb64(segment)))


def own_tokens(headers) -> list:
    """``(token, decoded, header name)`` for every signed-token-shaped value in the headers."""
    out, seen = [], set()
    for name, value in headers:
        for token in find_jwts(value):
            try:
                jwt = decode_jwt(token)
            except JwtError:
                continue
            if jwt.alg and token not in seen:
                seen.add(token)
                out.append((token, jwt, name))
    return out[:MAX_TOKENS]


def without_token(req: Req, token: str) -> Req:
    """``req`` with the token taken out: the cookie pair or the whole header that held it."""
    headers = []
    for k, v in req.headers:
        if token in v:
            if k.lower() != "cookie":
                continue
            v = "; ".join(p.strip() for p in v.split(";") if token not in p)
            if not v:
                continue
        headers.append((k, v))
    return req.with_(headers=headers)


def with_token(req: Req, token: str, new: str) -> Req:
    return req.with_(headers=[(k, v.replace(token, new)) for k, v in req.headers])


# ── the gate ─────────────────────────────────────────────────────────────────

@dataclass
class Gate:
    """One route on which the token is proven to matter."""

    ctx: object
    req: Req                    # with the client's default headers merged in
    shown: Req                  # what a finding may display: no token, only the request's own headers
    token: str
    jwt: DecodedJwt
    where: str
    base: Baseline
    damaged: Optional[bool] = None
    stripped: Optional[bool] = None
    last: Optional[Resp] = None

    @property
    def verified(self) -> bool:
        """The server rejected both the damaged and the missing signature."""
        return self.damaged is False and self.stripped is False

    def _verdict(self, resp: Resp, reflected=()) -> Optional[bool]:
        if not resp.ok or resp.status in (429, 502, 503, 504):
            return None
        if self.base.same(resp, reflected):
            return True
        return False if self.base.differs(resp, reflected, threshold=0.9) else None

    def without(self) -> Optional[bool]:
        return self._verdict(self.ctx.send(without_token(self.req, self.token), identity=False))

    def accepts(self, token: str) -> Optional[bool]:
        """True: same page as with the real token. False: clearly not. None: cannot tell."""
        self.last = self.ctx.send(with_token(self.req, self.token, token), identity=False)
        return self._verdict(self.last, (token, *token.split(".")))

    def proves(self, forged: str, *controls: str) -> bool:
        """``forged`` was accepted once: controls must be rejected, then it must work again."""
        return all(self.accepts(c) is False for c in controls) and self.accepts(forged) is True


@dataclass
class _State:
    lock: threading.Lock = field(default_factory=threading.Lock)
    locks: dict = field(default_factory=lambda: defaultdict(threading.Lock))
    values: dict = field(default_factory=dict)
    tries: dict = field(default_factory=lambda: defaultdict(int))
    routes: dict = field(default_factory=lambda: defaultdict(int))

    def once(self, key, make):
        """Compute ``key`` a single time even when several checks ask in parallel."""
        with self.lock:
            lock = self.locks[key]
        with lock:
            if key not in self.values:
                self.values[key] = make()
            return self.values[key]


def _state(ctx) -> _State:
    return ctx.__dict__.setdefault("_jwt_active", _State())     # Session is unhashable: keep it on the object


def _origin(url: str) -> str:
    u = urlsplit(url)
    return f"{u.scheme}://{u.netloc}"


def _why(ctx, req: Req, reason: str) -> None:
    """Say why a test could not start: each reason once per origin, with the first page it was met on."""
    _state(ctx).once(("why", _origin(req.url), reason), lambda: ctx.note(
        f"jwt: not tested on {req.method} {req.url.partition('?')[0]}: {reason}"[:300]))


def _open_gate(ctx, req: Req, full: Req, token: str, jwt: DecodedJwt, where: str) -> Optional[Gate]:
    state, group, path = _state(ctx), (_origin(req.url), token), urlsplit(req.url).path
    area = (*group, path.split("/")[1]) if path.count("/") > 1 else group
    with state.lock:
        if state.tries[group] >= MAX_TRIES or state.routes[group] >= MAX_ROUTES:
            extra = sum(k[:2] == group and len(k) > 2 for k in state.tries)
            if area == group or state.routes[area] or state.tries[area] >= MAX_ROUTES or not state.tries[area] and extra >= MAX_ROUTES + MAX_AREAS:
                return None     # enough routes were tested, or enough notes written
        for key in {group, area}:
            state.tries[key] += 1
    learned = ctx.baseline(req)
    if learned is None or not learned.stable_status:
        return _why(ctx, req, "the status of the page changes by itself")
    ended = "the session has ended: the token is past its expiry time and the page refuses it. Use a fresh token"
    if is_expired(jwt) and _REFUSED_TEXT.search(learned.samples[0].body[:20_000]):
        return _why(ctx, req, ended)        # a 200 that says "token expired" is a rejection
    base = Baseline(learned.samples, (token, *(s for s in jwt.segments if s)))
    shown = [(k, v) for k, v in req.headers if not find_jwts(v)] + [(where, "<your token, changed as described>")]
    gate = Gate(ctx, full, req.with_(headers=shown), token, jwt, where, base)
    unclear = "the answers change too much, or are errors, so an accepted token cannot be told from a refused one"
    alike = gate.without()
    if alike is not False:
        return _why(ctx, req, unclear if alike is None else
                    "the answer is the same without the token (public page, or another credential opens it)")
    alike = gate.accepts(".".join(secrets.token_hex(20) for _ in range(3)))
    if alike is not False:
        return _why(ctx, req, unclear if alike is None else
                    "text that is no token at all gets the same answer, so nothing reads the token here")
    if is_expired(jwt) and _shape(learned.samples[0]) and _shape(learned.samples[0]) == _shape(gate.last):
        return _why(ctx, req, ended)        # the same error object with another code: the expired token was refused too
    with state.lock:
        for key in {group, area}:
            state.routes[key] += 1
    if jwt.segments[2]:
        head = f"{jwt.segments[0]}.{jwt.segments[1]}."
        gate.damaged = gate.accepts(head + damaged_signature(jwt.segments[2]))
        gate.stripped = gate.accepts(head)
    return gate


def _shape(resp: Resp) -> set:
    """Paths of all values in a JSON answer; empty for anything else."""
    try:
        doc = json.loads(resp.body[:200_000])
        return {path for path, _ in _json_paths(doc)} if isinstance(doc, dict) else set()
    except (ValueError, RecursionError):
        return set()


def gates(ctx, req: Req, baseline: Resp):
    """Gates for the operator's tokens in this request; each route is opened only once."""
    if req.method == "DELETE" or (req.state_changing and not ctx.allows_risk("state_changing")):
        return
    merged = {k.lower(): (k, v) for k, v in (*ctx.client.headers, *req.headers)}
    full = req.with_(headers=tuple(merged.values()))
    tokens = own_tokens(full.headers)
    if not 200 <= baseline.status < 300:
        if tokens:
            _why(ctx, req, f"it answers {baseline.status} with your token" + (
                "; the token is past its expiry time" if is_expired(tokens[0][1]) else ""))
        return
    for token, jwt, where in tokens:
        gate = _state(ctx).once((req, token), lambda: _open_gate(ctx, req, full, token, jwt, where))
        if gate:
            yield replace(gate)     # checks run in parallel: each gets its own ``last``


def is_expired(jwt: DecodedJwt) -> bool:
    exp = jwt.payload.get("exp")
    return isinstance(exp, (int, float)) and not isinstance(exp, bool) and exp < time.time() - EXPIRY_LEEWAY


# ── checks ───────────────────────────────────────────────────────────────────

class _JwtCheck(Check):
    meaning = ("The identity claims were left unchanged, so no other account was touched. Whoever can make such a "
               "token can also choose its claims.")

    def run_request(self, ctx, req, baseline):
        for gate in gates(ctx, req, baseline):
            yield from self.probe(ctx, gate) or ()

    def probe(self, ctx, gate: Gate):
        raise NotImplementedError

    def report(self, gate: Gate, evidence: str, *, how: str, confidence: str = "confirmed", **detail):
        return self.finding(
            url=gate.req.url, request=gate.shown, response=gate.last, confidence=confidence,
            param=gate.where, point_kind="cookie" if gate.where.lower() == "cookie" else "header",
            evidence=f"{evidence} Without the token and with an undecodable token the answer was different.",
            description=self.meaning,
            detail={"forged_token": how, "alg": gate.jwt.alg, **detail})


def _info(cid, title, severity="critical", cwe="CWE-347", remediation="", refs=()):
    return CheckInfo(id=cid, title=title, scope="request", severity=severity, risk="safe", cwe=cwe,
                     tags=("auth", "jwt"), model="jwt_tool, Burp JWT Editor", remediation=remediation,
                     references=(*_REFS, *refs))


@register
class SignatureNotVerified(_JwtCheck):
    info = _info("jwt.signature_not_verified", "JWT signature is not verified", remediation=(
        "Call the library's verify function (not decode) on every request and reject tokens whose signature fails."))

    def probe(self, ctx, gate):
        head = f"{gate.jwt.segments[0]}.{gate.jwt.segments[1]}."
        for hit, name, token in (
                (gate.damaged, "every signature byte changed", lambda: head + damaged_signature(gate.jwt.segments[2])),
                (gate.stripped, "signature removed, header unchanged", lambda: head)):
            if hit and gate.proves(token(), ".".join(secrets.token_hex(20) for _ in range(3))):
                yield self.report(gate, f"Your token with {name} got the same answer as the valid one, twice.", how=name)
                return


@register
class AlgNone(_JwtCheck):
    info = _info("jwt.alg_none", "JWT with algorithm \"none\" is accepted", remediation=(
        "Pin the accepted algorithms in the verify call; never take the algorithm from the token."))

    def probe(self, ctx, gate):
        if not gate.verified and gate.jwt.segments[2]:
            return
        def unsigned(alg):
            return f"{_segment({**gate.jwt.header, 'alg': alg})}.{gate.jwt.segments[1]}."
        for alg in ("none", "None", "nOnE"):
            token = unsigned(alg)
            if gate.accepts(token):
                if gate.proves(token, unsigned("rv" + secrets.token_hex(3))):
                    yield self.report(gate, f"An unsigned copy of your token with alg \"{alg}\" got the same answer as "
                                            "the signed one, twice; the same copy with an unknown alg was rejected.",
                                      how=f"header alg set to {alg}, signature empty")
                return


@register
class WeakSecret(_JwtCheck):
    info = _info("jwt.weak_secret", "JWT is signed with a well-known default secret", cwe="CWE-1391", remediation=(
        "Replace the key with at least 32 random bytes from a secret store and invalidate the tokens issued so far."),
        refs=("https://www.rfc-editor.org/rfc/rfc7518#section-3.2",))

    def probe(self, ctx, gate):
        jwt = gate.jwt
        if not gate.verified or jwt.alg not in _HASHES:
            return
        secret = check_hmac_secret(gate.token, DEFAULT_SECRETS)
        if secret is None:
            return
        name = "rv" + secrets.token_hex(4)
        payload = _segment({**jwt.payload, name: 1})
        token = hs_token(jwt.header, payload, secret.encode())
        known = (f"The {jwt.alg} signature of your token verifies offline with a well-known default secret "
                 f"of {len(secret)} characters.")
        how = ("harmless extra claim added, signed again with the default secret; to see which one: "
               "check_hmac_secret(token, DEFAULT_SECRETS)")
        if gate.accepts(token) and gate.proves(token, hs_token(jwt.header, payload, secrets.token_bytes(32))):
            yield self.report(gate, f"{known} A token signed again with it was accepted twice; the same token signed "
                                    "with a random key was rejected.", how=how)
        else:       # the offline match is mathematically certain, only the live proof is missing
            yield self.report(gate, f"{known} The server did not accept the modified test token, so the live proof "
                                    "is missing.", how=how, confidence="firm")


@dataclass
class KeySet:
    url: str = ""
    keys: list = field(default_factory=list)        # JWK objects
    resp: Optional[Resp] = None
    why: str = "no key set at the usual addresses or in the discovery document"


def _jwks(resp: Resp) -> list:
    """The keys of a JWK set (RFC 7517), [] for anything else."""
    if resp.status != 200 or len(resp.body) > 200_000:
        return []
    try:
        doc = json.loads(resp.body)
    except (ValueError, RecursionError):
        return []
    rows = doc.get("keys") if isinstance(doc, dict) else None
    return [k for k in rows if isinstance(k, dict) and isinstance(k.get("kty"), str)][:20] if isinstance(rows, list) else []


def key_set(ctx, origin: str, issuer: str = "") -> KeySet:
    """The public key set of ``origin``, read once per scan. ``issuer``: base URL of a discovery document on the same origin."""
    base = (issuer or origin).rstrip("/")

    def read() -> KeySet:
        def get(url):
            return ctx.send(Req(url), identity=False)
        for path in () if issuer else JWKS_PATHS:
            resp = get(origin + path)
            if keys := _jwks(resp):
                return KeySet(origin + path, keys, resp)
        for path in DISCOVERY_PATHS[:1] if issuer else DISCOVERY_PATHS:
            resp = get(base + path)
            try:
                doc = json.loads(resp.body[:200_000]) if resp.status == 200 else None
                url = urljoin(base, str((doc if isinstance(doc, dict) else {}).get("jwks_uri") or ""))
            except (ValueError, RecursionError):
                continue
            if url == base:
                continue
            if not ctx.client.allows(url):
                return KeySet(why=f"the discovery document names a key set outside the scope ({_origin(url)})")
            resp = get(url)
            if keys := _jwks(resp):
                return KeySet(url, keys, resp)
        return KeySet()
    return _state(ctx).once(("jwks", base), read)


def _number(jwk: dict, name: str) -> int:
    return int.from_bytes(_unb64(jwk[name]), "big")


def public_key(jwk: dict):
    """``cryptography`` public key of an RSA, EC or Edwards JWK; None when it is unusable."""
    from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
    curves = {"P-256": ec.SECP256R1, "P-384": ec.SECP384R1, "P-521": ec.SECP521R1, "secp256k1": ec.SECP256K1}
    try:
        kty, curve = jwk["kty"], jwk.get("crv")
        if kty == "RSA":
            n, e = _number(jwk, "n"), _number(jwk, "e")
            return rsa.RSAPublicNumbers(e, n).public_key() if 1024 <= n.bit_length() <= 8192 and 3 <= e < 2**33 else None
        if kty == "EC" and curve in curves:
            return ec.EllipticCurvePublicNumbers(_number(jwk, "x"), _number(jwk, "y"), curves[curve]()).public_key()
        if kty == "OKP" and curve in ("Ed25519", "Ed448"):
            kind = ed25519.Ed25519PublicKey if curve == "Ed25519" else ed448.Ed448PublicKey
            return kind.from_public_bytes(_unb64(jwk["x"]))
    except Exception:            # the key set is the server's: a broken key is no key
        pass
    return None


def signs(jwk: dict, jwt: DecodedJwt) -> bool:
    """Offline: does this key of the set verify the operator's own token?"""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    try:
        data, sig = f"{jwt.segments[0]}.{jwt.segments[1]}".encode(), _unb64(jwt.segments[2])
        if jwk["kty"] == "oct":
            return jwt.alg in _HASHES and hmac.compare_digest(hmac.new(_unb64(jwk["k"]), data, _HASHES[jwt.alg]).digest(), sig)
        key = public_key(jwk)
        digest = {"256": hashes.SHA256, "384": hashes.SHA384, "512": hashes.SHA512}.get(jwt.alg[-3:], hashes.SHA512)()
        if key is None or jwk["kty"] != _KTY.get(jwt.alg[:2]):
            return False
        if jwk["kty"] == "RSA":
            pss = padding.PSS(padding.MGF1(digest), digest.digest_size)
            key.verify(sig, data, pss if jwt.alg[:2] == "PS" else padding.PKCS1v15(), digest)
        elif jwk["kty"] == "EC":
            half = len(sig) // 2
            key.verify(encode_dss_signature(*(int.from_bytes(p, "big") for p in (sig[:half], sig[half:]))), data, ec.ECDSA(digest))
        else:
            key.verify(sig, data)
        return True
    except (InvalidSignature, ValueError, KeyError, TypeError):
        return False


_KTY = {"RS": "RSA", "PS": "RSA", "ES": "EC", "Ed": "OKP"}


def _key_bytes(key) -> list:
    """The byte strings a server may hold for this public key, most usual first."""
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    spki = key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    forms = [("SPKI PEM", spki), ("SPKI PEM without final newline", spki.rstrip())]
    if isinstance(key, rsa.RSAPublicKey):
        forms.append(("PKCS#1 PEM", key.public_bytes(Encoding.PEM, PublicFormat.PKCS1)))
    elif not isinstance(key, ec.EllipticCurvePublicKey):       # libraries for Edwards curves pass the key as raw bytes
        forms.append(("raw key bytes", key.public_bytes(Encoding.Raw, PublicFormat.Raw)))
    return forms


@register
class KeyConfusion(_JwtCheck):
    info = _info("jwt.key_confusion", "JWT algorithm confusion: public key accepted as HMAC secret", remediation=(
        "Pin the algorithm per key (for example only RS256 for an RSA key) and use a current JWT library."),
        refs=("https://portswigger.net/web-security/jwt/algorithm-confusion",))

    def probe(self, ctx, gate):
        jwt, origin = gate.jwt, _origin(gate.req.url)
        kty = _KTY.get(jwt.alg[:2])
        if not gate.verified or not kty:
            return

        def skip(why):
            _why(ctx, gate.req, f"{self.info.id}: {why}")
        try:
            import cryptography  # noqa: F401
        except ImportError:
            return skip("needs the Python package 'cryptography'")
        found, issuer = key_set(ctx, origin), jwt.payload.get("iss")
        if not found.keys and isinstance(issuer, str) and issuer.startswith(origin + "/") and len(issuer) < 500:
            found = key_set(ctx, origin, issuer)
        if not found.keys:
            return skip(found.why)
        usable = [(k, key) for k in found.keys if k["kty"] == kty and (key := public_key(k))]
        if not usable:
            return skip(f"the key set at {found.url} has no usable {kty} key for a {jwt.alg} token")
        kid = jwt.header.get("kid")
        _, key = next((u for u in usable if u[0].get("kid") == kid), None) or next((u for u in usable if signs(u[0], jwt)), usable[0])
        header = {**jwt.header, "alg": "HS256"}
        for form, secret in _key_bytes(key):
            token = hs_token(header, jwt.segments[1], secret)
            if gate.accepts(token):
                if gate.proves(token, hs_token(header, jwt.segments[1], secrets.token_bytes(32))):
                    yield self.report(gate, f"Your {jwt.alg} token, signed as HS256 with the server's published public "
                                            "key as the secret, was accepted twice; with a random secret it was "
                                            "rejected.", how=f"alg HS256, HMAC key = public key as {form}", key_set=found.url)
                return


def private_part(jwk: dict) -> str:
    """What makes this JWK secret, proven by arithmetic for key pairs; "" for a public key.

    A ``d`` that does not belong to the public half is a mistake in the set, not a leaked key."""
    from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    try:
        if jwk["kty"] == "oct":
            return "a symmetric key (k)" if _unb64(jwk["k"]) else ""
        key = public_key(jwk)
        if key is None or not isinstance(jwk.get("d"), str):
            return ""
        d = _unb64(jwk["d"])
        if jwk["kty"] == "RSA":
            n, e = _number(jwk, "n"), _number(jwk, "e")
            fits = len(d) <= 1024 and all(pow(pow(m, e, n), int.from_bytes(d, "big"), n) == m for m in (2, 3, 65537))
        elif jwk["kty"] == "EC":
            fits = ec.derive_private_key(int.from_bytes(d, "big"), key.curve).public_key().public_numbers() == key.public_numbers()
        else:
            kind = ed25519.Ed25519PrivateKey if jwk["crv"] == "Ed25519" else ed448.Ed448PrivateKey
            raw = Encoding.Raw, PublicFormat.Raw
            fits = kind.from_private_bytes(d).public_key().public_bytes(*raw) == key.public_bytes(*raw)
        return f"the private half (d) of this {jwk['kty']} key" if fits else ""
    except Exception:            # the server's data, and the libraries raise many kinds of errors on it
        return ""


@register
class JwksPrivateKey(Check):
    info = CheckInfo(
        id="jwt.jwks_private_key", title="Public key set contains a secret key", scope="host", severity="high", cwe="CWE-321",
        tags=("auth", "jwt", "exposure"), model="jwt_tool",
        remediation="Publish only the public members of each key (RSA: n and e; EC: crv, x and y). Replace the key: it has to "
                    "count as known, and tokens signed with it must no longer be accepted.",
        references=("https://www.rfc-editor.org/rfc/rfc7517#section-9.2", "https://www.rfc-editor.org/rfc/rfc7518#section-6"))

    def run_host(self, ctx, base_url):
        try:
            import cryptography  # noqa: F401
        except ImportError:
            return
        found = key_set(ctx, _origin(base_url))
        hits = [(k, what) for k in found.keys if (what := private_part(k))]
        if not hits:
            return
        again = _jwks(ctx.send(Req(found.url), identity=False))
        confirmed = any(k in again for k, _ in hits)
        own = [jwt for _, jwt, _ in own_tokens(ctx.client.headers)]
        live = next((k for k, _ in hits if any(signs(k, jwt) for jwt in own)), None)
        jwk, what = next((h for h in hits if h[0] is live), hits[0])
        name = f"{jwk['kty']} key" + (f" with kid {str(jwk['kid'])[:60]!r}" if jwk.get("kid") else "")
        pair = jwk["kty"] != "oct"
        yield self.finding(
            url=found.url, request=Req(found.url), response=replace(found.resp, body="", raw=b""),     # never keep the key
            severity="critical" if live else "high", confidence="confirmed" if confirmed and (pair or live) else "firm",
            evidence=f"The key set anybody can read holds {what}: {name} (value withheld)."
                     + (" It was checked offline that it belongs to the public half." if pair else "")
                     + (" Your own token is signed with this key." if live else "")
                     + (" Read twice." if confirmed else " A second request did not show it."),
            description="Whoever has the key that signs tokens can make one for any account.",
            detail={"kid": str(jwk.get("kid") or "")[:100], "kty": jwk["kty"], "secret_keys": len(hits), "signs_your_token": bool(live),
                    "not_tested": ["No token was made with the key." if live else
                                   "Whether the application accepts tokens signed with this key: no token was made with it, and "
                                   "no token of yours was given that it signs."]})


@register
class KidPath(_JwtCheck):
    info = _info("jwt.kid_path", "JWT kid header selects a file as the key", remediation=(
        "Look kid up in a fixed table of keys; never build a path or query from it, and refuse empty keys."),
        refs=("https://cwe.mitre.org/data/definitions/73.html",))

    def probe(self, ctx, gate):
        jwt = gate.jwt
        if not gate.verified or "kid" not in jwt.header:
            return
        header = {**jwt.header, "alg": jwt.alg if jwt.alg in _HASHES else "HS256"}
        for kid in ("/dev/null", "../" * 10 + "dev/null"):
            token = hs_token({**header, "kid": kid}, jwt.segments[1], b"")
            if gate.accepts(token):
                # Second control: with the original kid an empty key must fail, or kid is not the cause.
                if gate.proves(token, hs_token({**header, "kid": kid}, jwt.segments[1], secrets.token_bytes(32)),
                               hs_token(header, jwt.segments[1], b"")):
                    yield self.report(gate, f"A token with kid \"{kid}\" signed with an empty key was accepted twice; "
                                            "with a random key, or with the original kid, it was rejected.",
                                      how=f"kid set to {kid}, {header['alg']} with an empty key")
                return


_rsa_lock = threading.Lock()
_rsa_key = None


def _own_rsa_key():
    """One throw-away key per process (generation is the slow part)."""
    global _rsa_key
    from cryptography.hazmat.primitives.asymmetric import rsa
    with _rsa_lock:
        if _rsa_key is None:
            _rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        return _rsa_key


@register
class EmbeddedJwk(_JwtCheck):
    info = _info("jwt.embedded_jwk", "JWT is verified with the key embedded in its own header", remediation=(
        "Ignore the jwk, jku and x5u headers; verify only with keys configured on the server."),
        refs=("https://nvd.nist.gov/vuln/detail/CVE-2018-0114",))

    def probe(self, ctx, gate):
        jwt = gate.jwt
        if not gate.verified or not jwt.alg.startswith(("RS", "PS")):
            return
        try:
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import padding
            key = _own_rsa_key()
        except ImportError:
            return
        pub = key.public_key().public_numbers()
        kid = "rv" + secrets.token_hex(6)
        jwk = {"kty": "RSA", "kid": kid, "use": "sig", "e": _b64(pub.e.to_bytes(3, "big")),
               "n": _b64(pub.n.to_bytes(256, "big"))}
        head = f"{_segment({**jwt.header, 'alg': 'RS256', 'kid': kid, 'jwk': jwk})}.{jwt.segments[1]}"
        signature = _b64(key.sign(head.encode(), padding.PKCS1v15(), hashes.SHA256()))
        token = f"{head}.{signature}"
        if gate.accepts(token) and gate.proves(token, f"{head}.{damaged_signature(signature)}"):
            yield self.report(gate, "A token signed with a key generated by this check, whose public half was put in the "
                                    "jwk header, was accepted twice; with a damaged signature it was rejected.",
                              how="alg RS256, own public key in the jwk header, signed with the matching private key")


@register
class ExpiredAccepted(_JwtCheck):
    info = _info("jwt.expired_accepted", "Expired JWT is still accepted", "medium", "CWE-613", remediation=(
        "Enable expiry validation in the JWT library and allow only a few minutes of clock skew."),
        refs=("https://www.rfc-editor.org/rfc/rfc7519#section-4.1.4",))
    meaning = "A token that leaks (logs, backups, a shared device) keeps working after the time it should have ended."

    def probe(self, ctx, gate):
        if not gate.verified or not is_expired(gate.jwt):
            return
        if gate.proves(gate.token, ".".join(secrets.token_hex(20) for _ in range(3))):
            hours = (time.time() - gate.jwt.payload["exp"]) / 3600
            yield self.report(gate, f"Your token expired {hours:.1f} hours ago and still gets the authenticated answer, "
                                    "repeatedly; a damaged signature is rejected, so the token is being read.",
                              how="none: the original, expired token")
