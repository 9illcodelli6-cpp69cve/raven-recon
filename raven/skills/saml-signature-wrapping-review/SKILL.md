---
name: saml-signature-wrapping-review
description: Load when a service provider accepts a SAMLResponse. Plans tests for removed signatures, wrapped assertions, comment truncation and parser differences, and names the library versions known to fail.
pack: identity
mode: guided
when: has:saml, param:samlresponse, path:*saml/acs*, path:*saml/consume*
cwe: CWE-347, CWE-345, CWE-290
ops: analyzers.saml_inspect, analyzers.saml_inspect_parse, analyzers.saml_inspect_extract
---
# SAML Signature Wrapping Review

## Purpose
An XML signature covers one element found by reference; the application reads the user's name from an element that it finds in its own way. If these are not the same element, the attacker writes the name. Plan the few variants that show the gap.

## Boundaries
- The best setup is the operator's own trial tenant with an own identity provider, where both users belong to them. With a customer's or the program's provider, forge only the operator's second account.
- No `DOCTYPE` with external entities in this test; that is another class with its own playbook.
- A forged login is used to read the profile page and then logged out.

## Workflow
1. Save a fresh `SAMLResponse` of the operator. `analyzers.saml_inspect` shows what is signed (Response, Assertion, both), the reference id, algorithms, and validity. The op reads only; it makes no altered messages.
2. Identify the implementation from error text, metadata, ACS path, or source. Known faults:

| Library | Fault | Fixed in |
|---|---|---|
| ruby-saml | signature check bypass, CVE-2024-45409 | 1.12.3, 1.17.0 |
| ruby-saml | two XML parsers disagree, CVE-2025-25291 and CVE-2025-25292 | 1.12.4, 1.18.0 |
| ruby-saml | namespace and canonicalisation errors, CVE-2025-66567 and CVE-2025-66568 | 1.18.0 (1.12.4 is still affected) |
| xml-crypto (Node) | altered signed content, CVE-2025-29774 and CVE-2025-29775 | 2.1.6, 3.2.1, 6.0.1 |
| samlify (Node) | wrapping, CVE-2025-47949 | 2.10.0 |

3. Let the operator send variants, each from a *new* login, since the ids and times run out. Build them in `run_command` from the saved file with byte-level edits; re-serialising the XML breaks the digest.
   1. control: unchanged, accepted;
   2. control: one letter of the NameID changed, signature kept. It must be refused, otherwise stop, nothing is verified;
   3. `ds:Signature` removed completely;
   4. where only the Assertion is signed: a second, unsigned Assertion naming account B beside it, placed first and then last. If the Response itself is signed, any insertion breaks the digest, so go to 5;
   5. signed original moved into `samlp:Extensions` or a `ds:Object`, forged copy in its place with another `ID`;
   6. same `ID` in both copies;
   7. comment inside the NameID: create the user `b@your-domain.raven-check.example` at the own identity provider, log in, and send `b@your-domain<!-- -->.raven-check.example`. Canonicalisation drops comments, so the signature stays valid, while some readers stop at the comment.
4. An encrypted assertion can be wrapped too, because the provider's public certificate is in its metadata. Say so to the operator; do not build it without need.

## Evidence to keep
- A diagram by element: what was signed, what was read, with ids.
- Session answer that shows B. Both XML files with signature values cut.

## When to stop
At the first variant that logs in as B. Refusal of all seven is a good result; exotic permutations are for a local copy of the library, not for the live host.

## Common mistakes
- Reusing one response for all variants and reading the replay protection as signature check.
- Skipping control 2.
