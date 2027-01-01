---
name: expression-language-injection
description: Load when a Java application evaluates ${...}, #{...}, %{...} or T(...) in parameters, headers, view names or validation messages. Covers telling SpEL, OGNL, Jakarta EL and MVEL apart with harmless static calls.
pack: injection
mode: guided
when: tech:*spring*, tech:*struts*, tech:*java*, tech:javaserver-faces, tech:*confluence*, path:*.action, path:*.do
cwe: CWE-917
checks: ssti.eval, evali.expression
ops: analyzers.error_leak
---
# Java Expression Language Injection

## Purpose
Java frameworks evaluate small expressions in places nobody thinks of as templates: bean-validation messages, view names, annotation values, routing headers, rule fields. Find the evaluation, name the language, and show whether classes are reachable, since that decides between medium and critical.

## Boundaries
- `Math.max` is the strongest call you make. It demonstrates static method access and has no side effect.
- Nothing touches `Runtime`, `ProcessBuilder`, class loaders, system properties or the request context map.
- Product-wide flaws (Struts, Confluence, Spring Cloud) are judged by version first. Sending a public exploit at a production host is the operator's decision under the program's rules on known CVEs.

## Workflow
1. Collect inputs that return transformed text: field validation errors, `lang`, `view`, `page`, `sort` in Spring Data, search DSLs, alert rules, mail subjects.
2. `active_scan(urls, checks=["ssti.eval", "evali.expression"])` on URL parameters. The first covers `${}`, `#{}` and `*{}`; the second covers values that are evaluated bare, without delimiters, in SpEL, OGNL, MVEL, Groovy and EL 3. Keep both selected, since the second leaves a template hit to the first. Engine notes such as `Java EL` or `SpEL/OGNL/Groovy` point here.
3. Validation messages: submit a wrong value that the message repeats, such as `zq${613*487}zq` in an e-mail field. 298531 inside the error text means that the input became part of a constraint message template.
4. Thymeleaf: a controller that returns user input as view name evaluates preprocessing. Probe `__${613*487}__::x`, and read the product in the "Error resolving template" text.
5. Discriminate with the table, then write down which feature evaluates.

## Telling the languages apart
| Probe inside the delimiters | SpEL | OGNL | Jakarta EL | MVEL |
|---|---|---|---|---|
| `'3'+4` | `34` | `34` | `7` | `34` |
| `T(java.lang.Math).max(2,9)` | 9 | error | error | error |
| `@java.lang.Math@max(2,9)` | error | 9 if static access is allowed | error | error |
| `Math.max(2,9)` | error | error | 9 from EL 3.0 | 9 |
| Typical delimiter | `#{}`, `${}`, bare | `%{}`, `${}` | `${}`, `#{}` | bare, `@{}` |

A SpEL answer to arithmetic but not to `T(...)` suggests `SimpleEvaluationContext`, which removes type references. Struts versions with a hardened `SecurityMemberAccess` refuse the OGNL static call in the same way.

## Version facts
- Spring Cloud Function up to 3.1.6 and 3.2.2: header `spring.cloud.function.routing-expression` was evaluated (CVE-2022-22963).
- Struts 2 `Content-Type` parsing error, 2.3.5 to 2.3.31 and 2.5 to 2.5.10: CVE-2017-5638. Confluence, OGNL in the URI: CVE-2022-26134.
- Hibernate Validator: text passed to `buildConstraintViolationWithTemplate` is interpolated; since 6.2, EL in custom violations is off unless enabled.

## Evidence to keep
- Product, string-plus-number and `max` answers, each with its request.
- Feature and parameter that evaluates, and whether a login is needed.

## When to stop
Static call returns 9: finished, the severity is clear. Arithmetic only: one try per row of the table, then report the limited context as it is.

## Common mistakes
- Taking property placeholder resolution (`${server.port}` style) for expression evaluation.
- URL-encoding slips: `#` starts a fragment and `%{` must be sent as `%25%7B`.
- Ignoring errors: `SpelEvaluationException: EL1008E` or `ognl.NoSuchPropertyException` names the language for free.
