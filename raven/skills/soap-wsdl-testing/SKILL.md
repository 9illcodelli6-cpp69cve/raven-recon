---
name: soap-wsdl-testing
description: Load when a host offers SOAP or WCF services, a WSDL, or ASMX and Axis or CXF paths. Turns the WSDL into requests and tests operation access, SOAPAction handling, XML features and WS-Security use.
pack: api
mode: guided
when: path:*.asmx*, path:*.svc*, path:*wsdl*, ctype:application/soap*, path:*/services/*+has:xml
cwe: CWE-306, CWE-611, CWE-436
checks: xxe.internal_entity, xxe.external_file, sqli.error, xpathi.error, xpathi.boolean
ops: importers.wsdl_inventory, importers.wsdl_signals, importers.wsdl_import
---
# SOAP and WSDL Testing

## Purpose
SOAP services are often the oldest code still connected to the core database. The WSDL names every operation, including administrative ones. Determine which can be called by whom, and whether the XML layer is configured safely.

## Boundaries
- Operations called `Update`, `Post`, `Submit`, `Cancel` or `Transfer` change business data. Call only reads, or operations on a record that the operator created.
- A WSDL can name other hosts in `soap:address`; check each with `get_scope`.
- An entity test uses an internal entity first. Entity expansion loads are never sent.

## Workflow
1. Fetch `?wsdl`, `?singleWsdl` (WCF), `?disco` (ASMX), and the XSD files it imports. Index pages to try once: `/services/` (CXF), `/axis2/services/listServices`.
2. Run `importers.wsdl_inventory` for operations and fields, `importers.wsdl_signals` for the order of work, and `importers.wsdl_import` for request templates.
3. Get one harmless operation to work. SOAP 1.1 uses `Content-Type: text/xml` and a `SOAPAction` header; SOAP 1.2 uses `application/soap+xml; action="..."`. The namespace must match the WSDL exactly.
4. Call the interesting reads without credentials, then as a normal user. Services published for a desktop client or a partner often authenticate in the client only.
5. Action against body: put an allowed operation in `SOAPAction` and a refused one in the body, then the reverse. A gateway may check the header while the service dispatches on the body.
6. Credentials inside the message: a `UserName` element, a WS-Security `UsernameToken`, or a `SessionId` field. Leave it empty, leave it out, and use B's user name with A's valid session.
7. XML parser: save the working request as a curl command (raw HTTP text is not an import format) and give the operator
   `raven-active scan --import soap-curl.txt --scope ws.example.com --check xxe.internal_entity --check xxe.external_file --check sqli.error --check xpathi.error --check xpathi.boolean --allow state-changing`
   Every POST counts as a write for the engine, hence the permission. Import a read operation, since the request is repeated several times.
8. Attachments: with MTOM, `<xop:Include href="...">` points to content. An `href` with an `http:` address of your callback host must not be fetched. Apache CXF had this flaw as CVE-2022-46364.
9. Other bindings: ASMX can accept plain GET or POST at `/Service.asmx/Operation?x=1`. If such a binding works with cookies, cross-site requests become possible.

## Faults
| Fault | Meaning |
|---|---|
| `ActionNotSupported`, "did not recognize the value of HTTP Header SOAPAction" | wrong action string |
| Deserialisation or "error in XML document" | reached the serializer, check namespaces |
| `InvalidSecurity`, `FailedAuthentication` | WS-Security is enforced |
| Exception type with stack trace | detailed faults are on; use it as a lead |

## Evidence to keep
- The WSDL part of the operation, the full envelope, and the answer with personal values masked.

## When to stop
When one protected-looking read has answered anonymously, or the parser question is settled for one endpoint of each service engine.

## Common mistakes
- Declaring an operation protected because of a namespace error.
- Scanning the WSDL URL itself and not the service.
- Reporting a public WSDL as a vulnerability.
