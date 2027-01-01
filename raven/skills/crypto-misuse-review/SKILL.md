---
name: crypto-misuse-review
description: Load when source code encrypts, signs, hashes, derives keys or creates tokens by its own logic. Checks what the construction promises against what an attacker can choose, see or replay.
pack: code-report
mode: offline
when: file:source
cwe: CWE-327, CWE-330, CWE-347, CWE-323, CWE-208
ops: reqlab.sequencer_analyze, reqlab.sequencer_requirements, analyzers.jwt_inspect
---
# Crypto Misuse Review

## Purpose
Judge the use, not the algorithm. AES is fine; AES with a repeated nonce, an unsigned cookie or a secret compared byte by byte is not. Report only when the misuse gives an attacker something.

## Boundaries
- Forge and decrypt only tokens, files and accounts that are yours, in the lab or harness.
- Never use a key taken from source against a live service, not even to prove that it is valid; say where it is and that it appears active.
- No cracking of hashes that belong to other people.

## Workflow
1. Inventory every place with the purpose next to it: session, reset token, licence, at-rest field, webhook signature, file link, password storage.
2. For each purpose name the needed property: confidentiality, integrity, freshness, binding to user or context, unpredictability. Then see which one the code does not provide.
3. Work through the usual failures:

| Code | Consequence for the attacker |
|---|---|
| GCM, CTR or ChaCha20 with fixed or reused nonce | two messages reveal their XOR; with GCM forgery too |
| CBC without MAC, distinct error for bad padding | decryption by oracle, bit flipping |
| ECB | blocks can be recognised and rearranged |
| `hash(secret + data)` with MD5, SHA-1, SHA-256 | length extension |
| Fields joined without separator before signing | `ab`+`c` equals `a`+`bc` |
| Signature checked over other bytes than are parsed | content swapped after verification |
| Algorithm or key id taken from the message | attacker selects the verification |
| Same key for two purposes | a token from one flow accepted in another |
| `Math.random`, `rand`, `random`, time or user id as seed | tokens predictable from samples |
| ECDSA with a repeated or biased nonce | private key recoverable |
| Password hashed with a fast digest | matters after a database leak only |

4. Freshness and binding: does the signed text contain expiry, audience, user id, action? Is a used token marked as used?
5. Failure handling: a verify function that returns false where the caller expects an exception, `catch` that continues, default "none" in a switch, certificate checks disabled outside tests.
6. Secrets of low entropy used as HMAC key, and public constants shipped as defaults in every installation.
7. For suspected weak randomness, read `reqlab.sequencer_requirements` for the needed sample, have the operator collect tokens from their own account, and run `reqlab.sequencer_analyze`. Reading the generator in source is stronger evidence than statistics.
8. Prove with two or three calls in a harness: two ciphertexts with equal nonce, a forged value accepted by the real verify function copied from the tree.

## Evidence to keep
- The construction in one line, like `cookie = base64(AES-CBC(k, iv=0, json))`.
- Harness, its output, and who can obtain the needed ciphertexts or tokens.

## When to stop
- The missing property is shown once. Recovering more plaintext adds nothing.
- If a known library handles the whole construction with its defaults, close the row.

## Common mistakes
- Reporting MD5 used as a cache key or ETag.
- Timing differences claimed without a measurement over a realistic network; mention them as hardening.
- Calling base64 or a hash "encryption" in the report.
- Recommending a new home-made scheme as the repair instead of an AEAD or the platform's signed-token library.
