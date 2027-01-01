---
name: xml-rpc-and-legacy-endpoints
description: Load when old service interfaces remain reachable, such as xmlrpc.php, .asmx and .svc services, Axis, CGI scripts, FrontPage paths or mobile APIs of retired apps. Covers harmless inventory calls and weaker controls beside the main login.
pack: server
mode: guided
when: path:*xmlrpc*, path:*xml-rpc*, path:*.asmx, path:*.svc, path:*/axis*, path:/cgi-bin/*, path:*.cgi, path:*_vti_bin*, path:*.cfm, path:*.do
cwe: CWE-1059, CWE-306, CWE-477
checks: xxe.internal_entity, exposure.files
tools: discover, history
ops: importers.wsdl_import, importers.wsdl_inventory, importers.wsdl_signals
---
# XML-RPC And Legacy Endpoints

## Purpose
Interfaces built before the current login, MFA and logging often still work. Find them, learn their methods from their own descriptions, and check whether they skip a control that the modern route enforces.

## Boundaries
- `system.multicall` packs many calls into one request and is known for hiding password guessing. Do not use it for that, nor at all with login methods.
- `pingback.ping` makes the server visit another site: target and source must be your own or the programme's, one call.
- Describe-and-list calls are fine; methods whose names say create, set, delete or send are not called.

## Workflow
1. Gather candidates. `raven-active history` lists archived addresses, which is where retired interfaces show. In current data use `list_endpoints(contains=".asmx")`, then `.svc`, `.cgi`, `xmlrpc`, `/services/`, `/ws/`, `/cgi-bin/`, `/v1/`.
2. Request descriptions: `?WSDL` or `?singleWsdl` for `.svc`, `/axis2/services/listServices`, `/services/` for CXF, `?_wadl`. Save and import with `importers.wsdl_import`; `importers.wsdl_inventory` lists the operations.
3. XML-RPC inventory is a POST with `Content-Type: text/xml`:
   `<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params/></methodCall>`
   A `methodResponse` with names, or a `fault` carrying `faultCode`, identifies the service.
4. Compare controls with the modern counterpart, using your own account: does the old login accept a password without the second factor, a deactivated user, an old password? Does it return more fields?
5. Parser check: the operator saves the captured POST as a curl command and scans it with `raven-active scan --import call.txt --scope HOST --check xxe.internal_entity --allow state-changing` (a POST is a write for the engine; take a harmless method). Evidence of entity expansion continues in `xxe-inband`.
6. For `.cgi` and `.cfm`, read the public page first and treat parameters like any other input; the injection skills apply unchanged.
7. Deep SOAP work has its own playbook, `soap-wsdl-testing`; for WordPress use `wordpress-core-and-rest`.

## Reading the answers
| Sign | Value |
|---|---|
| `XML-RPC server accepts POST requests only.` | WordPress `xmlrpc.php` is active, informational alone |
| ASMX page with an "Invoke" button | test form enabled: remote GET or POST protocol is on |
| `.svc` page with `svcutil.exe` text | WCF service, metadata possibly published |
| Login works without the second factor | strong finding, MFA bypass |
| Method list only, every call demands credentials | attack surface note, no report |

## Evidence to keep
- The description document and the inventory call.
- Same action through old and new interface, with the control that is missing in the old one.
- Last archived date, which suggests how long it has been forgotten.

## When to stop
When each legacy service was inventoried, and one control gap was shown or ruled out. Do not work through hundreds of operations by hand.

## Common mistakes
- Reporting `xmlrpc.php` because it exists.
- Trying amplification or brute force to add impact.
- Dropping a 500 answer: SOAP services return faults with that status, and the body holds the explanation.
