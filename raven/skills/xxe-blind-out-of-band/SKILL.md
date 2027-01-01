---
name: xxe-blind-out-of-band
description: Load when XML is parsed but nothing of it returns, as with asynchronous imports, SAML responses, invoices or sitemaps. Covers parameter entities, external DTD fetches, and judging whether a callback really came from the parser.
pack: injection
mode: guided
when: has:xml+has:api, has:saml, has:xml+has:upload, path:*/import*, path:*/soap*
cwe: CWE-611, CWE-918
checks: xxe.oob
tools: oob-listen
---
# Blind XXE

## Purpose
Without a reflected element, the parser has to come to you. A request for a unique DTD address proves external resolution. The remaining work is attribution: many systems fetch addresses they merely *see* in a body.

## Boundaries
- The DTD that your listener serves is empty, or declares one harmless text entity. Do not host one that reads a file and sends it back: exfiltration from a live server is beyond proof, even for `/etc/hostname`, unless the program invites it.
- Use `http://` to your own name. UNC paths (`\\host\share`) make Windows servers send credential hashes, and `jar:`, `ftp:` or `gopher:` add risk without adding proof.
- Listener and token belong to the operator; the agent only reads the result.

## Workflow
1. Confirm that XML is parsed at all: a malformed closing tag should change the answer, or the job's later status.
2. Request the run: `raven-active scan --import feed.curl --scope HOST --check xxe.oob --oob-server INTERACTSH-HOST --oob-wait 60 --allow state-changing`. Three variants go out, each with its own host name:

| Variant | Document | Survives when |
|---|---|---|
| parameter entity | `<!ENTITY % p SYSTEM "http://T1/"> %p;` inside the DTD | general entities are filtered or never referenced |
| external DTD | `<!DOCTYPE r SYSTEM "http://T2/">` | the internal subset is refused |
| general entity | `<!ENTITY a SYSTEM "http://T3/">` with `&a;` in the body | DTD loading is off and entity resolution is on |

3. For imports that take a URL, serve a well-formed XML file whose DTD points to a *second* token. The first hit is the importer's download, and only the second belongs to the parser.
4. In SAML, the DOCTYPE goes before the `Response` element of a decoded message from your own login. Parsing happens before signature validation, so a broken signature does not spoil the test.
5. No HTTP but DNS: try one variant on port 443, then accept DNS and describe egress as filtered.

## Who knocked?
- User agent `Java/17.0.x`, or none: typical for a JVM parser.
- Source belongs to the target's network and the path is exactly yours: parser.
- Mail security, chat preview or browser agents, or several fetches from different clouds: scanners that follow links.
- A control helps here: put a fourth token into a plain text element. If this is fetched as well, the DTD hits lose their value.

## Evidence to keep
- Variant, token, document, and the log line with time and source.
- The silent control token.
- Delay between submission and hit, which locates the queue.

## When to stop
One attributed HTTP hit, or two attributed DNS hits. Impact text: server-side requests from that host and potential file disclosure through the same parser. Load `ssrf-blind-out-of-band` only if the program rates by reachable targets.

## Common mistakes
- Claiming file read from a DNS lookup.
- Forgetting the trailing `%p;`: declared but never used, a parameter entity fetches nothing.
- Testing only the synchronous endpoint, while a nightly worker with another parser does the real import.
