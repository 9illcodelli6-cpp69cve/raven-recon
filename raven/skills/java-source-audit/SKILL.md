---
name: java-source-audit
description: Load when the source or decompiled code is Java or Kotlin on the server. Covers deserialisers, expression evaluation, MyBatis and JPA strings, path and XML defaults, and annotations that do not take effect.
pack: code-report
mode: offline
when: file:java, file:kotlin
cwe: CWE-502, CWE-917, CWE-89, CWE-611
tools: routes
ops: analyzers.deserialization_markers
---
# Java Source Audit

## Purpose
Read JVM server code for the defects its ecosystem produces: object graphs rebuilt from bytes, strings evaluated as expressions, and security annotations that look right but are never applied.

## Boundaries
- No Maven or Gradle run; both execute plugins from the build file. Decompile jars with the operator's CFR or jadx output instead.
- To show a deserialisation sink, a DNS callback to the operator's own listener or a harmless class from the classpath is enough. Generate no command gadget for a live system.

## Workflow
1. Locate entry points: `@RequestMapping` family, `@Path` (JAX-RS), `web.xml` servlets and filters, `@MessageMapping`, `@KafkaListener`, RMI or Hessian exporters, actuator endpoints.
   Spring MVC, WebFlux, JAX-RS and servlets with their filters and `web.xml` come ready from `raven-active routes ./src`; messaging and RMI do not. Read its `not_understood` and `unjudged_guard` lines first. There is no data-flow reader for Java here: `raven-active code` covers Python, PHP and JavaScript.
2. Bytes to objects: `ObjectInputStream.readObject`, `XMLDecoder`, XStream without an allow-list, Hessian, Kryo without class registration, SnakeYAML before 2.0 with the default constructor, Jackson `activateDefaultTyping` or `@JsonTypeInfo(use = Id.CLASS)`, Fastjson auto-type. An `ObjectInputFilter` may already narrow it: look for one globally.
3. Strings to behaviour:
   - SpEL `parseExpression(x)` with `StandardEvaluationContext`; OGNL, MVEL, JEXL; `ScriptEngine.eval`
   - Thymeleaf view names built from input (`return "pages/" + lang`), Freemarker or Velocity templates stored by users
   - `InitialContext.lookup(x)`, `Class.forName(x)`, `Method.invoke` with names from the request
4. Queries: MyBatis `${}` (text) against `#{}` (bound) in XML mappers, `createQuery("... " + x)`, `JdbcTemplate` with concatenation, `JpaSort.unsafe`, Hibernate `sqlRestriction`.
5. Files and processes:
   - `Paths.get(base).resolve(x)` returns `x` alone when it is absolute, whereas `new File(base, x)` appends; both accept `..`
   - compare `toRealPath()` or `normalize()` with `Path.startsWith`, not with `String.startsWith`
   - `ZipEntry.getName()` written without a check
   - `Runtime.exec(String)` splits on spaces and starts no shell, so look for added arguments rather than `;`
6. XML: `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, `TransformerFactory`, `SchemaFactory` and `SAXReader` each need their own hardening. One secured factory says nothing about the next.
7. Security that is not active:
   - `@PreAuthorize` without method security enabled, on a private method, or called through `this.` so that the proxy is skipped
   - a filter comparing `getRequestURI()`, which keeps `;x=1` and percent-encoding, while the dispatcher matches a decoded path
   - `permitAll` patterns listed before stricter ones
   - entities bound directly as `@RequestBody`, including `role` or `ownerId`
8. Kotlin: platform types may be null despite the signature; `BeanUtils.copyProperties(dto, entity)` copies every field with a matching name, in Java too.

## Evidence to keep
- Library and version from the built artefact, as the gadget and parser behaviour depends on it.
- Bean or XML configuration lines that prove the feature is on.

## When to stop
- All mappers, all `read*`/`parse*` factories and the security configuration are classified.
- A native deserialisation sink reachable without login: stop, write it up, ask how far proof may go.

## Common mistakes
- Judging from the decompiled `if` alone; decompilers sometimes reorder conditions. Check the bytecode when a finding hangs on it.
- Counting `PreparedStatement` as safe when the SQL text was concatenated before.
- Missing a second security configuration class with higher order.
