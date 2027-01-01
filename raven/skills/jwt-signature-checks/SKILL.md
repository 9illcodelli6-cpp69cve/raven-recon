---
name: jwt-signature-checks
description: Load when requests carry a JWT of your own account. Runs the engine checks for unverified signatures, algorithm none and default HMAC secrets, and explains ECDSA and JWE cases that need a hand.
pack: identity
mode: auto
when: has:jwt
cwe: CWE-347, CWE-1391
checks: jwt.signature_not_verified, jwt.alg_none, jwt.weak_secret
ops: analyzers.jwt_inspect, analyzers.jwt_inspect_check_secret, analyzers.jwt_inspect_find
---
# JWT Signature Checks

## Purpose
Answer one question: does this service refuse a token whose signature is wrong? Claims, lifetime and key headers are handled by the two sibling playbooks. A yes here means that anyone can write their own identity.

## Boundaries
- The checks keep `sub`, `role` and every other identity claim as they are. Do the same by hand; the proof needs no other person's account.
- The secret test is a comparison with a short list of published defaults, done offline. No cracking runs against the key.
- The token is the operator's. It belongs in the scan's session header, not in a message to you or in a note.

## Workflow
1. `analyzers.jwt_inspect_find` on saved traffic shows where tokens live: `Authorization`, cookies, `X-Amzn-Oidc-Data`, body fields, URLs. One site often has several issuers.
2. `analyzers.jwt_inspect` reads `alg`, `kid`, `typ`. Five segments mean JWE (encrypted); the checks do not apply to it.
3. Choose two or three *different services* that accept the token, not ten routes of one service. In a microservice estate one forgotten service is the normal finding.
4. The routes must answer with data that depends on the token. The engine tests this itself and stays silent where the token makes no difference.
5. With a session in the scan: `raven-active scan https://api.example.com/v1/me --scope api.example.com -H 'Authorization: Bearer YOUR_TOKEN' --check jwt.signature_not_verified --check jwt.alg_none --check jwt.weak_secret`.
6. By hand, where the engine has no check:
   - **ES256** on Java 15 to 18 without the April 2022 update: a signature of all zero bytes verifies (CVE-2022-21449). One request with 64 zero bytes as third segment.
   - **Gateway and back end**: if the gateway verifies, call the back end route that bypasses it, when such a host is in scope.
   - **Decoded only**: send the damaged token to logging, analytics, avatar and export routes that read the user from it.

## Reading the answers
| Check | Confidence | Next step |
|---|---|---|
| `signature_not_verified` confirmed | real | find which service, list what it serves |
| `alg_none` confirmed while a damaged signature is refused | real | same |
| `weak_secret` firm, not accepted live | key known, extra claim refused | perhaps another environment's key, tell the operator |
| nothing, and "token does not matter" in the log | route was public | pick another route |

## Evidence to keep
- The decoded header before and after, and the three answers: valid, altered, random.
- Status and a user-specific field of the altered request, redacted.

## When to stop
At the first confirmed check per service. Do not demonstrate by becoming an administrator: state that claims are free to choose, and let the program verify.

## Common mistakes
- Concluding from a 200 that the token was accepted, when the page serves everyone.
- Calling a token "vulnerable" because jwt.io can decode it. Payloads are readable by design.
