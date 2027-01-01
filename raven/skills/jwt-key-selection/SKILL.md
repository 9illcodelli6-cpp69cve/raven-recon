---
name: jwt-key-selection
description: Load when a JWT header has kid, jku, x5u or jwk, or when the issuer publishes a key set. Tests whether the sender can choose the key that verifies the token.
pack: identity
mode: auto
when: has:jwt+path:*jwks*, has:jwt+has:oauth, has:jwt+path:*.well-known/openid-configuration*, header:x-amzn-oidc-data
cwe: CWE-347, CWE-73, CWE-918
checks: jwt.kid_path, jwt.embedded_jwk, jwt.key_confusion, jwt.jwks_private_key
ops: analyzers.jwt_inspect, analyzers.oauth_oidc_discovery, reqlab.jwt_decode
---
# JWT Key Selection

## Purpose
A verifier that looks into the untrusted header to find its key can be handed the wrong one. Four doors exist: a public key used as shared secret, a key inside the header, a path or query built from `kid`, and a URL from which keys are fetched.

## Boundaries
- Key URLs point only to a host that the operator runs. Never to a file in a public repository of others or to an internal address.
- `kid` values stay harmless: `/dev/null`, a random word, a single quote. No file contents are fetched and no database is read through it.

## Workflow
1. Decode the header. Save the issuer's key set (`jwks_uri` from the discovery document) and note for each key `kid`, `kty`, `alg`, `use`.
2. Run the four checks with the operator's token on one authenticated route per service. The key set is read from the two usual paths, else from the `jwks_uri` of the origin's discovery document, also on another host when that is in scope. A test that could not start is named under "not tested" with the reason: page is public, session ended, no key set, key set outside the scope. In the last case the operator has to sign by hand with the downloaded key.
3. Key confusion by hand: take the RSA key as PEM, sign the unchanged payload with HS256 and the PEM text as secret. Variants that matter are SPKI or PKCS#1, and with or without the last newline. `jsonwebtoken` before 4.2.2 (CVE-2015-9235) is the known RSA case. PyJWT 1.5.0 to 2.3.0 (CVE-2022-29217) and python-jose up to 3.3.0 (CVE-2024-33663) already refuse RSA PEM text: they fail with Ed25519 or ECDSA keys in OpenSSH format, when the application also allows HS256.
4. `kid` by hand, one request each, signature valid wherever possible:

| `kid` value | Watch for |
|---|---|
| random word | error that names a file, table, key store or URL |
| `'` | database error text, then go to the SQL playbooks |
| existing key id of another `use` or tenant | accepted across tenants |
| very different type: number, `null`, object | stack trace |

5. `jku` and `x5u`: put a URL on the operator's callback host. A request that arrives proves the fetch, already a limited SSRF. If the server then accepts a token signed by the key served there, that is forgery. Where an allow-list answers, try what it compares: prefix, or an open redirect on the allowed host.
6. Key set hygiene: a `d`, `p` or `q` member, or `k` in an `oct` entry, is a private or shared key. `jwt.jwks_private_key` looks for it. Report at once and do not sign with it.

## Reading the answers
A finding needs the pair: forged token accepted, and the same token with one detail broken refused. The engine reports `confirmed` only with that pair; keep to the same rule by hand.

## Evidence to keep
- Decoded header, key type, signing method in words, and the two answers.
- Callback log line with time and path for `jku` or `x5u`.

## When to stop
One accepted forgery with the original identity. Changing `sub` adds risk and no knowledge.

## Common mistakes
- Trying confusion on a token that is HMAC-signed already.
- Forgetting that a rotated key set is cached: a refusal may come from an unknown `kid`, so leave `kid` unchanged for confusion tests.
