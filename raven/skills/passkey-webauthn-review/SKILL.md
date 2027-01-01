---
name: passkey-webauthn-review
description: Load when passkeys or security keys can be registered or used. Checks challenge handling, origin and user binding, user verification, adding a key without re-authentication, and weaker fallbacks.
pack: identity
mode: guided
when: path:*webauthn*, path:*passkey*, path:*fido*, param:attestationobject, param:clientdatajson
cwe: CWE-287, CWE-294, CWE-306, CWE-345
ops: analyzers.webauthn_review, reqlab.encoders_smart_decode, reqlab.json_get
---
# Passkey and WebAuthn Review

## Purpose
The cryptography is done by the authenticator and is rarely wrong. The server's bookkeeping is: which challenge, which user, which key, which origin. Test the bookkeeping, then the routes around it.

## Boundaries
- Keys are virtual authenticators in the operator's browser (Chromium DevTools, WebAuthn panel) on own accounts A and B.
- A signature cannot be forged and need not be; every test reuses or misplaces a genuine answer.

## Workflow
1. Save both option answers (`/register/options`, `/login/options`) and run `analyzers.webauthn_review`. Note `challenge`, `rp.id`, `userVerification`, `allowCredentials`, `excludeCredentials`, `timeout`.
2. Decode `clientDataJSON` from the finished request. It holds `type`, `challenge`, `origin`. At login the key signs the authenticator data plus the SHA-256 of this text.
3. Operator tests, one each:

| Test | Sound answer |
|---|---|
| send the same login answer twice | refused, challenge consumed |
| answer for challenge 1 after asking for challenge 2, and after some minutes | refused |
| A's answer with `username`, `userHandle` or `userId` of B in the JSON around it | refused; the account comes from the credential id |
| B's challenge id with A's answer | refused |
| a registration answer (`webauthn.create`) at the login route | refused |
| register a credential id that already belongs to A while in B | refused |
| `userVerification: "required"`, authenticator set to not verify the user (UV flag off) | refused, otherwise a stolen key alone is enough |

4. Origin. `rp.id` is usually the parent domain so that subdomains work. Then a script on *any* subdomain can ask for a signature, and the server must compare `origin` with a list. Test from a lab page only if the operator holds such a subdomain; otherwise read the code or state the risk.
5. **Adding a key.** With a plain session, no password, no second factor: can a passkey be registered? A short session theft becomes permanent access. Is there a mail? Is the key listed, and can it be removed?
6. **User lookup.** `allowCredentials` for an entered name returns credential ids and transports. Different answers for unknown names reveal accounts; sound servers invent stable fake ids.
7. **Fallback.** "Try another way" decides the real strength. If a mailed code replaces the key, then phishing resistance is gone; a fact for the report only when the product promises otherwise.
8. The signature counter: synced passkeys send 0 always. Missing counter checks are not a finding.

## Evidence to keep
- Option answer, decoded `clientDataJSON`, and the altered outer field.
- The account that the server logged in.

## When to stop
When user binding and replay are answered and adding a key was tried once. Remove the test keys.

## Common mistakes
- Changing `clientDataJSON` at login and reading the refusal as an origin check: the signature broke first. At registration with attestation `none` nothing signs it, so there an edited origin is accepted only if the server does not compare it, and that alone harms nobody.
- Reporting `attestation: "none"`: it is the recommended setting for consumer sites.
