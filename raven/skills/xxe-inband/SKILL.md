---
name: xxe-inband
description: Load when an endpoint takes XML, SOAP, SAML, RSS or XML-RPC, or a JSON endpoint also accepts an XML content type, and part of the document comes back. Covers entity checks, parser defaults and one harmless file as proof.
pack: injection
mode: auto
when: has:xml, has:saml, ctype:text/xml, ctype:application/xml, ctype:application/soap*
cwe: CWE-611, CWE-776
checks: xxe.internal_entity, xxe.external_file
ops: analyzers.xxe_surface_review
---
# XXE With a Visible Result

## Purpose
Climb a short ladder and stop at the first missing rung: the endpoint parses XML, the parser accepts a DOCTYPE, it expands an entity, it resolves an *external* one. Each rung has its own test, and only the last is a high finding.

## Boundaries
- One marker file: `/etc/passwd` or `C:\Windows\win.ini` through the check, `/etc/hostname` by hand. Keys, application config and `/proc/self/environ` stay closed.
- Two flat entities at the most. Nested expansion ("billion laughs") is a denial of service.
- Do not point a `SYSTEM` identifier at internal addresses to look around; an SSRF claim has its own playbook.
- A SOAP or order document may create a record. The engine treats each POST as state-changing and asks for that class.

## Workflow
1. Find consumers: `toolkit_run("analyzers.xxe_surface_review", ...)` on captures, then WSDLs, `xmlrpc.php`, feed importers, SAML ACS endpoints, `/services/`.
2. JSON endpoint? Resend the body as `<root>` with one element per key and `Content-Type: application/xml`. Same status as before means a second parser is listening (JAX-RS and older Spring or ASP.NET Web API do this by configuration).
3. The operator runs `raven-active scan --import soap.curl --scope HOST --check xxe.internal_entity --check xxe.external_file --allow state-changing`. For an XML value in a GET parameter, `active_scan` with the same two checks is enough.
4. By hand, rung two: `<!DOCTYPE r [<!ENTITY a "zq81">]>` with `&a;` in an element that the response repeats. Choose a text field, not an id or a date.
5. Rung three: `<!ENTITY a SYSTEM "file:///etc/hostname">`.
6. You control only a fragment, not the document head? A DOCTYPE is impossible; try `<xi:include xmlns:xi="http://www.w3.org/2001/XInclude" parse="text" href="file:///etc/hostname"/>`.
7. Entity expands but nothing external returns: load `xxe-blind-out-of-band`.

## Parser defaults
| Parser | Default |
|---|---|
| Java `DocumentBuilderFactory`, `SAXParserFactory`, StAX | external entities resolved unless switched off |
| libxml2 since 2.9 in PHP and Ruby (Nokogiri) | not loaded, unless code sets `LIBXML_NOENT` or `noent` |
| Python lxml | local entities were resolved by default before 5.0, only internal ones since |
| .NET `XmlDocument`, from framework 4.5.2 | resolver is null, safe |
| Python `xml.etree` | external entities are not fetched |
| PHP, version 8 included, when `LIBXML_NOENT` is passed to `simplexml_load_string` or `loadXML` | the usual vulnerable pattern |

## Evidence to keep
- Document sent, and the response element holding the file's first line. Redact account names from `/etc/passwd`.
- The refused or literal version (`&amp;a;`) as control.

## When to stop
One file, once. "DOCTYPE is disallowed" or "DTD is prohibited" ends the test for that endpoint. Internal entities alone are a hardening note, and many programs reject those.

## Common mistakes
- Placing the entity in an attribute: external entities are illegal there.
- Reading files containing `<` or `&` and concluding "blocked" when the parser merely choked.
- Breaking a signed SAML message and blaming the DTD: note which error came first.
- Keeping `Content-Type: application/json` on the XML body.
