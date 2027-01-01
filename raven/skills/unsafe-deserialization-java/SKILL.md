---
name: unsafe-deserialization-java
description: Load when a Java application takes serialized objects, JSF view state, rememberMe cookies, or JSON, XML or YAML that names classes. Covers recognising the format, wrong-type probes that run no gadget, and reading the exception.
pack: injection
mode: guided
when: param:javax.faces.viewstate, ctype:application/x-java-serialized-object, tech:*shiro*, tech:javaserver-faces, tech:*weblogic*, tech:wildfly
cwe: CWE-502
tools: oob-listen
ops: analyzers.deserialization_markers, reqlab.encoders_smart_decode
---
# Java Deserialization

## Purpose
Show that the server builds objects of a class *you* choose. This can be seen from the exception it throws for a harmless wrong type. Gadget chains add nothing to that proof, and they execute code.

## Boundaries
- Payload content is limited to a string, an integer, an invented class name, or one DNS lookup to the operator's listener.
- No command gadget, no class upload, no JNDI answer from your listener. Code execution is demonstrated in a lab with the same libraries, if at all.
- Never alter a state object belonging to another session.

## Workflow
1. Recognise the format with `toolkit_run("analyzers.deserialization_markers", ...)`:

| Marker | Format |
|---|---|
| bytes `ac ed 00 05`, Base64 `rO0AB` | native Java stream |
| Base64 `H4sI` | gzip, unpack and look again |
| `javax.faces.ViewState` with a short `number:number` value | state kept on the server, nothing to test |
| `rememberMe=deleteMe` in a `Set-Cookie` | Apache Shiro, encrypted stream |
| `["com.acme.X", {...}]` or `"@class"` in JSON | Jackson with polymorphic types |
| `"@type"` | Fastjson |
| `<java.util...>`, class names as XML tags | XStream or `XMLDecoder` |
| `!!com.acme.X` in YAML | SnakeYAML |

2. Integrity: flip one byte near the end. `StreamCorruptedException` or `EOFException` means it was parsed without a signature. "Invalid MAC", or a silent fresh state, means that it is protected.
3. Wrong type, native stream: send the serialized string `zq81`, which is `rO0ABXQABHpxODE=`. `ClassCastException: java.lang.String cannot be cast to ...` proves that an arbitrary object was read before any check.
4. Text formats: replace the class by `zq.Nope81`. The reaction distinguishes the cases:
   - Jackson `InvalidTypeIdException: Could not resolve type id`, where the client names the type;
   - Fastjson `autoType is not support`, so the guard is on;
   - XStream `CannotResolveClassException` against `ForbiddenClassException` (allow-list, the default since 1.4.18).
5. No visible errors: the operator can send the publicly known URL and HashMap object that causes only a DNS lookup of their token. It uses JDK classes alone and runs nothing.
6. `filter status: REJECTED` tells of a JEP 290 filter. Your class reached it and was refused.

## Version leads
- Shiro before 1.2.5 shipped a fixed cookie key (CVE-2016-4437).
- SnakeYAML before 2.0 built arbitrary types with the default constructor (CVE-2022-1471).
- Application servers (WebLogic T3, JBoss invokers) are rated by version and reachability, not by probing.

## Evidence to keep
- Original value, modified value, exception text with the first application frames.
- The missing signature, shown by the flipped byte.
- Libraries on the class path, if an error page or a bundle lists them.

## When to stop
`ClassCastException`, unknown-class error or one DNS hit. State the consequence: exploitable as soon as a gadget library is present, and name those you have evidence for.

## Common mistakes
- Reporting `rO0` in a cookie without having checked the signature.
- Throwing an entire payload collection at the endpoint. It is loud, and some entries write files.
- Overlooking GWT-RPC, which looks similar but uses its own typed protocol.
